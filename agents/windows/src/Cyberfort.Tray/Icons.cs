using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;

namespace Cyberfort.Tray;

internal enum TrayState { Protected, Attention, Unprotected, Offline }

/// <summary>Shield icons drawn at runtime: blue (protected), amber (attention), red (unprotected), grey (offline).</summary>
internal static partial class Icons
{
    public static readonly Color Blue = Color.FromArgb(37, 99, 235);
    public static readonly Color Amber = Color.FromArgb(217, 119, 6);
    public static readonly Color Red = Color.FromArgb(220, 38, 38);
    public static readonly Color Grey = Color.FromArgb(107, 114, 128);

    public static Color ColorOf(TrayState s) => s switch
    {
        TrayState.Protected => Blue,
        TrayState.Attention => Amber,
        TrayState.Unprotected => Red,
        _ => Grey,
    };

    public static Bitmap Shield(int size, TrayState state)
    {
        var bmp = new Bitmap(size, size);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        float s = size;
        using var path = new GraphicsPath();
        path.AddLines([new PointF(s * .5f, s * .04f), new PointF(s * .9f, s * .18f), new PointF(s * .9f, s * .48f)]);
        path.AddBezier(s * .9f, s * .48f, s * .9f, s * .74f, s * .72f, s * .9f, s * .5f, s * .97f);
        path.AddBezier(s * .5f, s * .97f, s * .28f, s * .9f, s * .1f, s * .74f, s * .1f, s * .48f);
        path.AddLines([new PointF(s * .1f, s * .48f), new PointF(s * .1f, s * .18f)]);
        path.CloseFigure();
        using (var fill = new SolidBrush(ColorOf(state))) g.FillPath(fill, path);
        using var pen = new Pen(Color.White, Math.Max(1.6f, s * .11f)) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round };
        if (state == TrayState.Protected)
            g.DrawLines(pen, [new PointF(s * .3f, s * .5f), new PointF(s * .45f, s * .65f), new PointF(s * .71f, s * .37f)]);
        else if (state == TrayState.Offline)
            g.DrawLine(pen, s * .32f, s * .52f, s * .68f, s * .52f);
        else
        {
            g.DrawLine(pen, s * .5f, s * .28f, s * .5f, s * .56f);
            using var dot = new SolidBrush(Color.White);
            var r = Math.Max(1.2f, s * .07f);
            g.FillEllipse(dot, s * .5f - r, s * .72f - r, 2 * r, 2 * r);
        }
        return bmp;
    }

    public static Icon TrayIcon(TrayState state)
    {
        using var bmp = Shield(32, state);
        var h = bmp.GetHicon();
        try { return (Icon)Icon.FromHandle(h).Clone(); }
        finally { DestroyIcon(h); }
    }

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyIcon(IntPtr handle);
}
