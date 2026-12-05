/*
 * CYBERFORT file-system minifilter (Filter Manager).
 *
 * STATUS: source only. NOT YET COMPILED OR TESTED. Must be built with the WDK on Windows, tested on a
 * test-signing VM under Driver Verifier and HLK, and attestation/WHQL signed before any release.
 *
 * Design (see docs/architecture/05-component-diagrams.md):
 *  - Minimal kernel code: no parsing, no scanning, no policy in the kernel.
 *  - Before an executable image is mapped, ask the user-mode service for a verdict, with a timeout.
 *  - When a file that was written is closed, notify the service asynchronously.
 *  - FAIL OPEN: no connected service, timeout, low memory or any error => allow the I/O.
 *  - Never re-enter for the service's own I/O (its process is excluded).
 */
#include <fltKernel.h>
#include <ntstrsafe.h>
#include "CyberfortShared.h"

#define CF_TAG 'tfyC'
#define CF_SCAN_TIMEOUT_MS 3000

typedef struct _CF_GLOBALS {
    PFLT_FILTER Filter;
    PFLT_PORT ServerPort;
    PFLT_PORT ClientPort;          /* single client: CyberfortSvc */
    PEPROCESS ClientProcess;
    EX_PUSH_LOCK PortLock;
} CF_GLOBALS;

static CF_GLOBALS g;

typedef struct _CF_STREAMHANDLE_CTX {
    BOOLEAN Modified;
    ULONGLONG BytesWritten;
} CF_STREAMHANDLE_CTX, *PCF_STREAMHANDLE_CTX;

DRIVER_INITIALIZE DriverEntry;
static NTSTATUS FLTAPI CfUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);
static NTSTATUS FLTAPI CfInstanceSetup(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
                                       _In_ DEVICE_TYPE VolumeDeviceType, _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType);
static FLT_PREOP_CALLBACK_STATUS FLTAPI CfPreAcquireSection(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID *Ctx);
static FLT_PREOP_CALLBACK_STATUS FLTAPI CfPreWrite(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID *Ctx);
static FLT_PREOP_CALLBACK_STATUS FLTAPI CfPreCleanup(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID *Ctx);
static NTSTATUS FLTAPI CfPortConnect(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerCookie, _In_reads_bytes_opt_(Size) PVOID Context, _In_ ULONG Size, _Outptr_result_maybenull_ PVOID *ConnectionCookie);
static VOID FLTAPI CfPortDisconnect(_In_opt_ PVOID ConnectionCookie);

static const FLT_CONTEXT_REGISTRATION Contexts[] = {
    { FLT_STREAMHANDLE_CONTEXT, 0, NULL, sizeof(CF_STREAMHANDLE_CTX), CF_TAG },
    { FLT_CONTEXT_END }
};

static const FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION, 0, CfPreAcquireSection, NULL },
    { IRP_MJ_WRITE, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, CfPreWrite, NULL },
    { IRP_MJ_CLEANUP, 0, CfPreCleanup, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION Registration = {
    sizeof(FLT_REGISTRATION), FLT_REGISTRATION_VERSION, 0,
    Contexts, Callbacks, CfUnload, CfInstanceSetup,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

static BOOLEAN CfIsClientProcess(VOID)
{
    return g.ClientProcess != NULL && PsGetCurrentProcess() == g.ClientProcess;
}

/* Sends a notification. For synchronous messages *Allow receives the verdict; defaults to TRUE (fail open). */
static VOID CfNotify(_In_ PFLT_CALLBACK_DATA Data, _In_ ULONG Type, _In_ ULONGLONG BytesWritten, _Out_opt_ PBOOLEAN Allow)
{
    PFLT_FILE_NAME_INFORMATION name = NULL;
    CF_NOTIFICATION *msg = NULL;
    CF_REPLY reply = { 1 };
    ULONG replyLen = sizeof(reply);
    LARGE_INTEGER timeout;
    NTSTATUS st;
    PFLT_PORT port;

    if (Allow) *Allow = TRUE;

    FltAcquirePushLockShared(&g.PortLock);
    port = g.ClientPort;
    if (port == NULL) {
        FltReleasePushLock(&g.PortLock);
        return; /* no service connected: fail open */
    }

    st = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &name);
    if (!NT_SUCCESS(st)) goto out;

    msg = (CF_NOTIFICATION *)ExAllocatePool2(POOL_FLAG_PAGED, sizeof(*msg), CF_TAG);
    if (msg == NULL) goto out;

    msg->Version = CF_PROTOCOL_VERSION;
    msg->Type = Type;
    msg->ProcessId = HandleToUlong(PsGetCurrentProcessId());
    msg->BytesWritten = BytesWritten;
    msg->PathLengthBytes = min((ULONG)name->Name.Length, (ULONG)(sizeof(msg->Path) - sizeof(WCHAR)));
    RtlCopyMemory(msg->Path, name->Name.Buffer, msg->PathLengthBytes);
    msg->Path[msg->PathLengthBytes / sizeof(WCHAR)] = L'\0';

    if (Type == CfMsgScanBeforeExecute) {
        timeout.QuadPart = -10000LL * CF_SCAN_TIMEOUT_MS; /* relative, 100ns units */
        st = FltSendMessage(g.Filter, &port, msg, sizeof(*msg), &reply, &replyLen, &timeout);
        if (st == STATUS_SUCCESS && replyLen >= sizeof(CF_REPLY) && Allow) {
            *Allow = reply.Allow ? TRUE : FALSE;
        }
        /* STATUS_TIMEOUT or any error: keep Allow = TRUE (fail open) */
    } else {
        timeout.QuadPart = -10000LL * 100; /* don't block the closing thread for long */
        (VOID)FltSendMessage(g.Filter, &port, msg, sizeof(*msg), NULL, NULL, &timeout);
    }

out:
    FltReleasePushLock(&g.PortLock);
    if (msg) ExFreePoolWithTag(msg, CF_TAG);
    if (name) FltReleaseFileNameInformation(name);
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI
CfPreAcquireSection(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID *Ctx)
{
    BOOLEAN allow = TRUE;
    UNREFERENCED_PARAMETER(FltObjects);
    *Ctx = NULL;

    /* Only image (executable) mappings, at PASSIVE_LEVEL, not from our own service. */
    if (Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType != SyncTypeCreateSection ||
        Data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection != PAGE_EXECUTE ||
        KeGetCurrentIrql() != PASSIVE_LEVEL || CfIsClientProcess()) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    CfNotify(Data, CfMsgScanBeforeExecute, 0, &allow);
    if (!allow) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI
CfPreWrite(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID *Ctx)
{
    PCF_STREAMHANDLE_CTX ctx = NULL;
    NTSTATUS st;
    *Ctx = NULL;

    if (CfIsClientProcess() || FltObjects->FileObject == NULL) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    st = FltGetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject, (PFLT_CONTEXT *)&ctx);
    if (st == STATUS_NOT_FOUND) {
        st = FltAllocateContext(g.Filter, FLT_STREAMHANDLE_CONTEXT, sizeof(CF_STREAMHANDLE_CTX), PagedPool, (PFLT_CONTEXT *)&ctx);
        if (!NT_SUCCESS(st)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
        RtlZeroMemory(ctx, sizeof(*ctx));
        st = FltSetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject, FLT_SET_CONTEXT_KEEP_IF_EXISTS, ctx, NULL);
        if (!NT_SUCCESS(st)) {
            FltReleaseContext(ctx);
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
    } else if (!NT_SUCCESS(st)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    ctx->Modified = TRUE;
    ctx->BytesWritten += Data->Iopb->Parameters.Write.Length;
    FltReleaseContext(ctx);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI
CfPreCleanup(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID *Ctx)
{
    PCF_STREAMHANDLE_CTX ctx = NULL;
    *Ctx = NULL;
    if (FltObjects->FileObject == NULL) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (NT_SUCCESS(FltGetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject, (PFLT_CONTEXT *)&ctx))) {
        if (ctx->Modified && KeGetCurrentIrql() == PASSIVE_LEVEL) {
            CfNotify(Data, CfMsgFileModified, ctx->BytesWritten, NULL);
        }
        FltReleaseContext(ctx);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static NTSTATUS FLTAPI
CfInstanceSetup(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
                _In_ DEVICE_TYPE VolumeDeviceType, _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    /* Attach to local disk file systems only (NTFS, ReFS, FAT, exFAT); skip network and named pipes. */
    if (VolumeDeviceType == FILE_DEVICE_NETWORK_FILE_SYSTEM) return STATUS_FLT_DO_NOT_ATTACH;
    switch (VolumeFilesystemType) {
    case FLT_FSTYPE_NTFS: case FLT_FSTYPE_REFS: case FLT_FSTYPE_FAT: case FLT_FSTYPE_EXFAT:
        return STATUS_SUCCESS;
    default:
        return STATUS_FLT_DO_NOT_ATTACH;
    }
}

static NTSTATUS FLTAPI
CfPortConnect(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerCookie, _In_reads_bytes_opt_(Size) PVOID Context,
              _In_ ULONG Size, _Outptr_result_maybenull_ PVOID *ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ServerCookie);
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Size);
    *ConnectionCookie = NULL;
    FltAcquirePushLockExclusive(&g.PortLock);
    g.ClientPort = ClientPort;
    g.ClientProcess = PsGetCurrentProcess();
    FltReleasePushLock(&g.PortLock);
    return STATUS_SUCCESS; /* MaxConnections = 1 enforces a single client */
}

static VOID FLTAPI CfPortDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    FltAcquirePushLockExclusive(&g.PortLock);
    FltCloseClientPort(g.Filter, &g.ClientPort);
    g.ClientPort = NULL;
    g.ClientProcess = NULL;
    FltReleasePushLock(&g.PortLock);
}

static NTSTATUS FLTAPI CfUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    if (g.ServerPort) FltCloseCommunicationPort(g.ServerPort);
    FltUnregisterFilter(g.Filter);
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS st;
    PSECURITY_DESCRIPTOR sd = NULL;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING portName = RTL_CONSTANT_STRING(CF_PORT_NAME);
    UNREFERENCED_PARAMETER(RegistryPath);

    RtlZeroMemory(&g, sizeof(g));
    FltInitializePushLock(&g.PortLock);

    st = FltRegisterFilter(DriverObject, &Registration, &g.Filter);
    if (!NT_SUCCESS(st)) return st;

    /* Port DACL: SYSTEM and Administrators only (FltBuildDefaultSecurityDescriptor). */
    st = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(st)) {
        InitializeObjectAttributes(&oa, &portName, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, sd);
        st = FltCreateCommunicationPort(g.Filter, &g.ServerPort, &oa, NULL, CfPortConnect, CfPortDisconnect, NULL, 1);
        FltFreeSecurityDescriptor(sd);
    }
    if (NT_SUCCESS(st)) st = FltStartFiltering(g.Filter);
    if (!NT_SUCCESS(st)) {
        if (g.ServerPort) FltCloseCommunicationPort(g.ServerPort);
        FltUnregisterFilter(g.Filter);
    }
    return st;
}
