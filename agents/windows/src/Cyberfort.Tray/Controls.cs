using System.ComponentModel;
using System.Drawing.Drawing2D;

namespace Cyberfort.Tray;

/// <summary>White rounded card on the page background. Put content in <see cref="Body"/> (a vertical stack).</summary>
internal class Card : Panel
{
    public FlowLayoutPanel Body { get; } = new()
    {
        FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, Location = new Point(20, 16),
        Margin = new Padding(0), Padding = new Padding(0),
    };

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Color Fill
    {
        get => Body.BackColor;
        set { Body.BackColor = value; Invalidate(); }
    }

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Color Stroke { get; set; } = Theme.Border;

    public Card()
    {
        DoubleBuffered = true;
        BackColor = Theme.Page;
        Body.BackColor = Theme.Card;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Padding = new Padding(0, 0, 20, 16);
        Margin = new Padding(0, 0, 0, 14);
        SetStyle(ControlStyles.ResizeRedraw, true);
        Controls.Add(Body);
    }

    /// <summary>Inner width available to content.</summary>
    public int Inner => Math.Max(200, MinimumSize.Width - 40);

    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        using var path = Theme.Rounded(new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f), 10);
        using var fill = new SolidBrush(Fill);
        using var pen = new Pen(Stroke);
        e.Graphics.FillPath(fill, path);
        e.Graphics.DrawPath(pen, path);
    }
}

/// <summary>Flat button: filled (primary) or outlined (secondary).</summary>
internal sealed class FlatButton : Button
{
    public FlatButton(string text, bool primary = false)
    {
        Text = text;
        FlatStyle = FlatStyle.Flat;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Padding = new Padding(14, 6, 14, 6);
        Margin = new Padding(0, 0, 10, 0);
        Font = Theme.Bold;
        Cursor = Cursors.Hand;
        UseVisualStyleBackColor = false;
        Primary = primary;
    }

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public bool Primary
    {
        get => field;
        set
        {
            field = value;
            BackColor = value ? Theme.Accent : Theme.Card;
            ForeColor = value ? Color.White : Theme.Text;
            FlatAppearance.BorderSize = value ? 0 : 1;
            FlatAppearance.BorderColor = Theme.Border;
            FlatAppearance.MouseOverBackColor = value ? Theme.AccentDark : Theme.Page;
            FlatAppearance.MouseDownBackColor = value ? Theme.AccentDark : Theme.Border;
        }
    }

    protected override void OnEnabledChanged(EventArgs e)
    {
        base.OnEnabledChanged(e);
        BackColor = !Enabled ? Theme.Border : Primary ? Theme.Accent : Theme.Card;
    }
}

/// <summary>Sidebar navigation item with an icon glyph and an active marker.</summary>
internal sealed class NavButton : Control
{
    private readonly string _glyph;
    private bool _hover;
    private int _badge;

    public NavButton(string glyph, string text)
    {
        _glyph = glyph;
        Text = text;
        Height = 40;
        Dock = DockStyle.Top;
        Cursor = Cursors.Hand;
        DoubleBuffered = true;
        ForeColor = Theme.SidebarText;
        BackColor = Theme.Sidebar;
        Font = new Font("Segoe UI", 10f);
    }

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public bool Active
    {
        get => field;
        set { field = value; Invalidate(); }
    }

    /// <summary>Small red counter (e.g. quarantined items); 0 hides it.</summary>
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public int Badge
    {
        get => _badge;
        set { if (_badge != value) { _badge = value; Invalidate(); } }
    }

    protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { _hover = false; Invalidate(); base.OnMouseLeave(e); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;
        g.Clear(Theme.Sidebar);
        if (Active || _hover)
        {
            using var b = new SolidBrush(Active ? Theme.SidebarActive : Theme.SidebarHover);
            using var p = Theme.Rounded(new RectangleF(10, 3, Width - 20, Height - 6), 8);
            g.FillPath(b, p);
        }
        if (Active)
        {
            using var accent = new SolidBrush(Theme.Accent);
            g.FillRectangle(accent, 10, 12, 3, Height - 24);
        }
        var fg = Active ? Color.White : ForeColor;
        using var glyph = Theme.Glyph(13f);
        TextRenderer.DrawText(g, _glyph, glyph, new Rectangle(24, 0, 24, Height), fg, TextFormatFlags.VerticalCenter | TextFormatFlags.HorizontalCenter);
        TextRenderer.DrawText(g, Text, Font, new Rectangle(58, 0, Width - 90, Height), fg, TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
        if (_badge > 0)
        {
            var s = _badge > 99 ? "99+" : _badge.ToString(System.Globalization.CultureInfo.CurrentCulture);
            using var small = new Font("Segoe UI Semibold", 8f);
            var size = TextRenderer.MeasureText(s, small);
            var r = new RectangleF(Width - 26 - size.Width, (Height - 18) / 2f, size.Width + 8, 18);
            using var red = new SolidBrush(Theme.Red);
            using var pill = Theme.Rounded(r, 9);
            g.FillPath(red, pill);
            TextRenderer.DrawText(g, s, small, Rectangle.Round(r), Color.White, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
        }
    }
}

/// <summary>Base class for the pages shown in the main window.</summary>
internal abstract class Page : UserControl
{
    protected Page()
    {
        BackColor = Theme.Page;
        Dock = DockStyle.Fill;
        AutoScroll = true;
        Font = Theme.Body;
        DoubleBuffered = true;
    }

    public abstract string Title { get; }

    /// <summary>Latest status from the service (every 1–3 seconds while the window is open).</summary>
    public virtual void Render(System.Text.Json.Nodes.JsonObject status) { }

    /// <summary>Called when the page is shown, to load data that isn't part of the status.</summary>
    public virtual Task OnShownAsync() => Task.CompletedTask;

    /// <summary>
    /// Removes and disposes child controls. Controls.Clear() alone keeps every removed control's window
    /// handle alive; pages re-render every 1-2 seconds, so that leaked handles until Windows refused to
    /// create more ("Error creating window handle").
    /// </summary>
    protected static void ClearAndDispose(Control parent)
    {
        var old = parent.Controls.Cast<Control>().ToArray();
        parent.Controls.Clear();
        foreach (var c in old) c.Dispose();
    }

    protected static Label Lbl(string text, Font? font = null, Color? color = null, int maxWidth = 0) => new()
    {
        Text = text, AutoSize = true, Font = font ?? Theme.Body, ForeColor = color ?? Theme.Text,
        MaximumSize = new Size(maxWidth, 0), Margin = new Padding(0, 0, 0, 4),
    };

    protected static Label Icon(string glyph, Color color, float size = 20f) => new()
    {
        Text = glyph, Font = Theme.Glyph(size), ForeColor = color, AutoSize = true, Margin = new Padding(0, 2, 12, 0),
    };

    /// <summary>A vertical stack that fills the page width (cards go inside).</summary>
    protected static FlowLayoutPanel Stack() => new()
    {
        FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, Dock = DockStyle.Top,
        BackColor = Theme.Page, Padding = new Padding(0),
    };

    protected static FlowLayoutPanel Row(params Control[] controls)
    {
        var r = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 8, 0, 0), Padding = new Padding(0) };
        r.Controls.AddRange(controls);
        return r;
    }

    /// <summary>Called with the card width after a resize (for wrapping labels and sizing lists).</summary>
    protected virtual void OnFit(int width) { }

    /// <summary>Keeps cards as wide as the page as the window is resized.</summary>
    protected void FitWidth(FlowLayoutPanel stack)
    {
        void Fit()
        {
            var w = Math.Max(360, ClientSize.Width - Padding.Horizontal - SystemInformation.VerticalScrollBarWidth - 4);
            foreach (Control c in stack.Controls)
            {
                c.MinimumSize = new Size(w, 0);
                c.MaximumSize = new Size(w, 0);
                if (c is Card card) card.Body.MaximumSize = new Size(w - 40, 0);
            }
            OnFit(w);
        }
        Resize += (_, _) => Fit();
        stack.ControlAdded += (_, _) => Fit();
        Fit();
    }
}
