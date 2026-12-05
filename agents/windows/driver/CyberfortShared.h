/*
 * CYBERFORT minifilter <-> CyberfortSvc message contract.
 * Shared by the kernel driver (C) and mirrored in C# (Cyberfort.Agent.Core/Monitoring/FilterPortClient.cs).
 * Any change here must bump CF_PROTOCOL_VERSION in both places.
 */
#pragma once

#define CF_PORT_NAME          L"\\CyberfortPort"
#define CF_PROTOCOL_VERSION   1
#define CF_MAX_PATH_CHARS     1024

typedef enum _CF_MSG_TYPE {
    CfMsgScanBeforeExecute = 1,   /* synchronous: driver waits (bounded) for allow/deny */
    CfMsgFileModified      = 2    /* asynchronous: written file closed, scan and feed ransomware detector */
} CF_MSG_TYPE;

typedef struct _CF_NOTIFICATION {
    unsigned long Version;
    unsigned long Type;              /* CF_MSG_TYPE */
    unsigned long ProcessId;
    unsigned long PathLengthBytes;   /* not including terminator */
    unsigned long long BytesWritten; /* CfMsgFileModified only */
    wchar_t Path[CF_MAX_PATH_CHARS];
} CF_NOTIFICATION;

typedef struct _CF_REPLY {
    unsigned long Allow;             /* 1 = allow, 0 = block */
} CF_REPLY;
