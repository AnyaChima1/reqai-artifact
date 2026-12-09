"""Draws the five figures of the paper with matplotlib. Run: python3 make_figures.py"""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle, Ellipse, Polygon, FancyArrowPatch, Circle
from matplotlib.lines import Line2D

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["DejaVu Serif"],
    "mathtext.fontset": "dejavuserif",
    "font.size": 7.5,
    "pdf.fonttype": 42,
})
W = 6.3            # text width of the CEUR one-column class in inches
INK = "#1a1a1a"
SHADE = "#dbe7f5"  # added attributes
PANEL = "#f4f4f1"
GREY = "#555555"


def canvas(width, height, xmax, ymax):
    fig, ax = plt.subplots(figsize=(width, height))
    ax.set_xlim(0, xmax)
    ax.set_ylim(0, ymax)
    ax.axis("off")
    fig.subplots_adjust(left=0, right=1, top=1, bottom=0)
    return fig, ax


def arrow(ax, p, q, style="-|>", ls="-", lw=0.8, color=INK, rad=0.0, ms=7):
    a = FancyArrowPatch(p, q, arrowstyle=style, mutation_scale=ms, lw=lw, color=color,
                        linestyle=ls, connectionstyle=f"arc3,rad={rad}",
                        shrinkA=0, shrinkB=0, zorder=3)
    ax.add_patch(a)
    return a


def box(ax, x, y, w, h, text="", fc="white", ec=INK, lw=0.8, fs=7.5, bold=False, round_=False, zorder=2):
    if round_:
        p = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.08",
                           fc=fc, ec=ec, lw=lw, zorder=zorder)
    else:
        p = Rectangle((x, y), w, h, fc=fc, ec=ec, lw=lw, zorder=zorder)
    ax.add_patch(p)
    if text:
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs,
                fontweight="bold" if bold else "normal", zorder=zorder + 1, linespacing=1.15)
    return p


# ---------------------------------------------------------------- Figure: method overview
def fig_method():
    fig, ax = canvas(W, 1.75, 12.6, 3.5)
    steps = [
        ("Step 1", "Collect sources and\nmisuse scenarios",
         "operating policy,\nratings and standards,\nIETF draft, M1 and M2", "list of sources"),
        ("Step 2", "Write the\nrequirement records",
         "sources, tiers,\ndeadline of each\naction class", "requirement records"),
        ("Step 3", "Apply the\nplacement rule",
         "deadline $d$ of each\naction class,\nledger threshold $T$",
         "placement, fault\nassumption and deadline-\nmiss response per class"),
        ("Step 4", "Derive enforcement\nrequirements",
         "placement of each\naction class,\nM1 and M2", "requirements on the\ntwo paths (AR-15 to\nAR-23 in the case)"),
        ("Step 5", "Trace requirements\nto checks",
         "requirement records,\npolicy rules,\ncomponents", "check for each\nrequirement"),
    ]
    bw, bh, gap, x0, y0 = 2.14, 1.05, 0.36, 0.23, 1.25
    for i, (num, name, inp, out) in enumerate(steps):
        x = x0 + i * (bw + gap)
        box(ax, x, y0, bw, bh, fc=PANEL, round_=True)
        ax.text(x + bw / 2, y0 + bh - 0.2, num, ha="center", va="center", fontsize=7, fontweight="bold")
        ax.text(x + bw / 2, y0 + 0.4, name, ha="center", va="center", fontsize=6.8, linespacing=1.1)
        ax.text(x + bw / 2, y0 + bh + 0.3, inp, ha="center", va="bottom", fontsize=6.4, color=GREY, linespacing=1.1)
        arrow(ax, (x + bw / 2, y0 + bh + 0.27), (x + bw / 2, y0 + bh + 0.02), lw=0.6, color=GREY, ms=5)
        arrow(ax, (x + bw / 2, y0 - 0.02), (x + bw / 2, y0 - 0.27), lw=0.6, ms=5)
        ax.text(x + bw / 2, y0 - 0.31, out, ha="center", va="top", fontsize=6.4, linespacing=1.1)
        if i < len(steps) - 1:
            arrow(ax, (x + bw + 0.03, y0 + bh / 2), (x + bw + gap - 0.03, y0 + bh / 2))
    fig.savefig("fig-method.pdf")
    plt.close(fig)


# ---------------------------------------------------------------- Figure: misuse cases
def actor(ax, x, y, label, color=INK, fill="white"):
    ax.add_patch(Circle((x, y + 0.42), 0.13, fc=fill, ec=color, lw=0.9, zorder=3))
    ax.add_line(Line2D([x, x], [y + 0.29, y - 0.05], color=color, lw=0.9))
    ax.add_line(Line2D([x - 0.2, x + 0.2], [y + 0.17, y + 0.17], color=color, lw=0.9))
    ax.add_line(Line2D([x, x - 0.17], [y - 0.05, y - 0.33], color=color, lw=0.9))
    ax.add_line(Line2D([x, x + 0.17], [y - 0.05, y - 0.33], color=color, lw=0.9))
    ax.text(x, y - 0.42, label, ha="center", va="top", fontsize=7.3)


def usecase(ax, x, y, text, w=2.5, h=0.78, misuse=False, fs=7):
    e = Ellipse((x, y), w, h, fc=INK if misuse else "white", ec=INK, lw=0.9, zorder=2)
    ax.add_patch(e)
    ax.text(x, y, text, ha="center", va="center", fontsize=fs, color="white" if misuse else INK,
            zorder=3, linespacing=1.1)


def fig_misuse():
    fig, ax = canvas(W, 3.05, 12.6, 6.1)
    # system boundary
    box(ax, 1.75, 0.25, 9.15, 5.6, fc="white", lw=0.8)
    ax.text(6.3, 5.67, "Enforcement of authority requirements", ha="center", va="center",
            fontsize=7.3, style="italic")
    xa, xb, xc = 3.05, 5.95, 9.4
    # use cases
    usecase(ax, xa, 4.75, "Propose an action", w=2.2)
    usecase(ax, xa, 3.05, "Decide on\na proposal", w=2.2)
    usecase(ax, xa, 1.3, "Execute a\npermitted action", w=2.2)
    usecase(ax, xb, 4.2, "Decide at the site\n(one policy engine)", w=2.45)
    usecase(ax, xb, 1.9, "Decide on the ledger\n(validators agree)", w=2.45)
    # misuse cases
    usecase(ax, xc, 4.2, "M1 Faulty enforcement:\ncontrol the component\nthat decides", w=2.6, h=1.0, misuse=True, fs=6.7)
    usecase(ax, xc, 1.9, "M2 Late enforcement:\nthe decision arrives\nafter the deadline", w=2.6, h=1.0, misuse=True, fs=6.7)
    # actors
    actor(ax, 0.8, 4.7, "Agent")
    actor(ax, 11.8, 3.05, "Attacker", fill=INK)
    ax.add_line(Line2D([1.05, xa - 1.1], [4.75, 4.75], color=INK, lw=0.8))
    ax.add_line(Line2D([11.5, xc + 1.2], [3.3, 3.95], color=INK, lw=0.8))
    ax.add_line(Line2D([11.5, xc + 1.2], [2.8, 2.15], color=INK, lw=0.8))
    # include relations
    arrow(ax, (xa, 4.36), (xa, 3.46), style="->", ls=(0, (4, 3)), lw=0.7)
    ax.text(xa + 0.08, 3.91, "«include»", fontsize=6.2, va="center")
    arrow(ax, (xa, 1.69), (xa, 2.64), style="->", ls=(0, (4, 3)), lw=0.7)
    ax.text(xa + 0.08, 2.16, "«include»", fontsize=6.2, va="center")
    # the two ways to decide specialise the decision
    arrow(ax, (xb - 1.12, 3.93), (xa + 1.0, 3.3), style="-|>", lw=0.8, ms=9).set_facecolor("white")
    arrow(ax, (xb - 1.12, 2.17), (xa + 1.0, 2.8), style="-|>", lw=0.8, ms=9).set_facecolor("white")
    # threatens
    arrow(ax, (xc - 1.3, 4.3), (xb + 1.21, 4.3), style="->", lw=0.8)
    ax.text(7.63, 4.45, "«threatens»", fontsize=6, ha="center")
    arrow(ax, (xc - 1.3, 1.8), (xb + 1.21, 1.8), style="->", lw=0.8)
    ax.text(7.63, 1.55, "«threatens»", fontsize=6, ha="center")
    # mitigates (the cross)
    arrow(ax, (xb + 0.95, 3.9), (xc - 1.1, 2.3), style="->", ls=(0, (4, 3)), lw=0.8)
    arrow(ax, (xb + 0.95, 2.2), (xc - 1.1, 3.8), style="->", ls=(0, (4, 3)), lw=0.8)
    ax.text(7.3, 3.44, "«mitigates»", fontsize=6, ha="center", va="center", rotation=-48.8, zorder=5,
            bbox=dict(fc="white", ec="none", pad=0.6))
    ax.text(7.3, 2.66, "«mitigates»", fontsize=6, ha="center", va="center", rotation=48.8, zorder=5,
            bbox=dict(fc="white", ec="none", pad=0.6))
    fig.savefig("fig-misuse.pdf")
    plt.close(fig)


# ---------------------------------------------------------------- Figure: conceptual model
def klass(ax, x, y, w, title, attrs=(), shaded=(), th=0.42, ah=0.3, fs=7):
    """UML class with its top-left corner at (x, y). Returns (x, y_bottom, w, h)."""
    h = th + max(len(attrs), 0) * ah + (0.1 if attrs else 0)
    ax.add_patch(Rectangle((x, y - h), w, h, fc="white", ec=INK, lw=0.8, zorder=2))
    ax.text(x + w / 2, y - th / 2, title, ha="center", va="center", fontsize=fs, fontweight="bold", zorder=4)
    if attrs:
        ax.add_line(Line2D([x, x + w], [y - th, y - th], color=INK, lw=0.8, zorder=3))
        for i, a in enumerate(attrs):
            ya = y - th - 0.05 - (i + 0.5) * ah
            if i in shaded:
                ax.add_patch(Rectangle((x + 0.02, ya - ah / 2), w - 0.04, ah, fc=SHADE, ec="none", zorder=2.5))
            ax.text(x + 0.1, ya, a, ha="left", va="center", fontsize=fs - 0.6, zorder=4)
    return x, y - h, w, h


def assoc(ax, pts, label=None, lpos=None, m1=None, m2=None, m1pos=None, m2pos=None, la="center"):
    xs, ys = zip(*pts)
    ax.add_line(Line2D(xs, ys, color=INK, lw=0.8, zorder=1))
    if label:
        ax.text(lpos[0], lpos[1], label, fontsize=6.2, style="italic", ha=la, va="center", zorder=4)
    if m1:
        ax.text(m1pos[0], m1pos[1], m1, fontsize=6, ha="center", va="center")
    if m2:
        ax.text(m2pos[0], m2pos[1], m2, fontsize=6, ha="center", va="center")


def fig_model():
    fig, ax = canvas(W, 3.75, 12.6, 7.5)
    # row 1
    src = klass(ax, 0.15, 7.3, 2.55, "Source", ["kind: O, R, D or M"])
    chk = klass(ax, 0.15, 5.2, 2.55, "Check", ["kind: G, T, S, F, L, C or A"])
    req = klass(ax, 4.0, 7.3, 2.75, "Authority requirement",
                ["identifier", "statement", "tier", "deadline class", "fault assumption",
                 "deadline-miss response", "source", "acceptance criterion"], shaded=(3, 4, 5))
    act = klass(ax, 8.0, 7.3, 1.95, "Action class", ["deadline $d$"])
    ast = klass(ax, 10.9, 7.3, 1.55, "Asset", ["criticality"])
    rule = klass(ax, 8.0, 4.85, 1.95, "Placement rule", ["ledger threshold $T$"])
    enf = klass(ax, 7.55, 2.95, 2.85, "Enforcement component", [])
    spe = klass(ax, 5.0, 1.25, 2.2, "Site policy engine", ["signed policy version"])
    led = klass(ax, 8.2, 1.25, 1.55, "Ledger", [])
    val = klass(ax, 10.95, 1.25, 1.5, "Validator", [])

    # Source - requirement
    assoc(ax, [(2.7, 6.9), (4.0, 6.9)], "yields", (3.35, 7.05), "1..*", "*", (2.92, 6.76), (3.86, 6.76))
    # Check - requirement
    assoc(ax, [(2.7, 4.8), (4.0, 4.8)], "verifies", (3.35, 4.95), "1..*", "1..*", (2.92, 4.66), (3.8, 4.66))
    # requirement - action class
    assoc(ax, [(6.75, 6.9), (8.0, 6.9)], "governs", (7.38, 7.05), "*", "*", (6.88, 6.76), (7.88, 6.76))
    # action class - asset
    assoc(ax, [(9.95, 6.9), (10.9, 6.9)], "taken on", (10.43, 7.05), "*", "1..*", (10.06, 6.76), (10.7, 6.76))
    # action class - placement rule
    assoc(ax, [(8.975, act[1]), (8.975, 4.85)], "placed by", (9.08, 5.55), "*", "1", (8.86, 6.38), (8.86, 4.98), la="left")
    # placement rule - enforcement component
    assoc(ax, [(8.975, rule[1]), (8.975, 2.95)], "assigns the path of", (9.08, 3.52), None, "0..1", None, (8.78, 3.08), la="left")
    # requirement - enforcement component (fault assumption names the component)
    assoc(ax, [(5.375, req[1]), (5.375, 2.74), (7.55, 2.74)], "enforced by", (5.48, 3.3), "*", "*",
          (5.26, req[1] - 0.14), (7.42, 2.6), la="left")
    # generalisation: subclasses -> enforcement component
    yj = 1.85
    ax.add_line(Line2D([6.1, 6.1, 8.975, 8.975], [1.25, yj, yj, 1.25], color=INK, lw=0.8, zorder=1))
    ax.add_line(Line2D([8.6, 8.6], [yj, enf[1] - 0.24], color=INK, lw=0.8, zorder=1))
    ax.add_patch(Polygon([(8.6, enf[1]), (8.46, enf[1] - 0.24), (8.74, enf[1] - 0.24)], closed=True,
                         fc="white", ec=INK, lw=0.8, zorder=3))
    # composition: ledger - validators
    yc = 1.25 - 0.21
    d = 0.11
    ax.add_patch(Polygon([(9.75, yc), (9.75 + d * 1.4, yc + d), (9.75 + d * 2.8, yc), (9.75 + d * 1.4, yc - d)],
                         closed=True, fc=INK, ec=INK, lw=0.8, zorder=3))
    ax.add_line(Line2D([9.75 + d * 2.8, 10.95], [yc, yc], color=INK, lw=0.8, zorder=1))
    ax.text(10.5, yc + 0.22, "$n \\geq 3f+1$", fontsize=6, ha="center", va="center")
    # legend
    ax.add_patch(Rectangle((0.15, 0.35), 0.32, 0.22, fc=SHADE, ec="none"))
    ax.text(0.57, 0.46, "attribute that the scheme adds", fontsize=6.4, va="center")
    fig.savefig("fig-model.pdf")
    plt.close(fig)


# ---------------------------------------------------------------- Figure: two enforcement paths
def fig_paths():
    fig, ax = canvas(W, 2.55, 12.6, 5.1)
    LOCAL, LEDGER = "#e6eef9", "#fbeee6"
    box(ax, 0.1, 2.25, 1.1, 0.7, "Agent", round_=True)
    box(ax, 2.1, 2.0, 1.45, 1.2, "Placement\nrule", round_=True)
    arrow(ax, (1.2, 2.6), (2.1, 2.6))
    ax.text(1.65, 2.74, "proposal", fontsize=6.2, ha="center")
    ax.text(2.82, 1.72, "deadline $d$,\nthreshold $T$", fontsize=6.2, ha="center", va="top", color=GREY)
    # refused
    arrow(ax, (2.82, 3.2), (2.82, 3.85), ls=(0, (3, 2)), lw=0.7)
    ax.text(2.82, 3.92, "no deadline:\nrefused", fontsize=6.2, ha="center", va="bottom")
    # local path panel
    box(ax, 4.6, 3.3, 4.55, 1.65, fc=LOCAL, ec="#3b6fb5", round_=True, zorder=1)
    ax.text(4.75, 4.74, "Local path", fontsize=7, fontweight="bold", va="center")
    box(ax, 5.0, 3.52, 3.75, 0.9, "Site policy engine\nsigned, registered policy version", round_=True, fs=7)
    # ledger path panel
    box(ax, 4.6, 0.15, 4.55, 2.2, fc=LEDGER, ec="#c8643c", round_=True, zorder=1)
    ax.text(4.75, 2.14, "Ledger path", fontsize=7, fontweight="bold", va="center")
    ax.text(6.87, 1.8, "every validator evaluates the policy", fontsize=6.3, ha="center", va="center")
    for i, lab in enumerate(["$V_1$", "$V_2$", "…", "$V_n$"]):
        x = 4.95 + i * 1.0
        if lab == "…":
            ax.text(x + 0.38, 1.18, lab, ha="center", va="center", fontsize=8)
        else:
            box(ax, x, 0.85, 0.76, 0.66, lab, round_=True, fs=7.3)
    ax.text(6.87, 0.5, "a block commits with the verdict\nthat $2f+1$ validators computed", fontsize=6.3,
            ha="center", va="center", linespacing=1.1)
    # rule -> paths
    arrow(ax, (3.55, 2.95), (4.6, 4.0), rad=-0.18)
    ax.text(3.78, 3.72, "$d < T$", fontsize=6.6, ha="center")
    arrow(ax, (3.55, 2.25), (4.6, 1.25), rad=0.18)
    ax.text(3.78, 1.38, "$d \\geq T$", fontsize=6.6, ha="center")
    # dispatch, actuator, operator
    box(ax, 10.0, 2.15, 1.25, 0.9, "Dispatch", round_=True)
    box(ax, 11.6, 2.25, 0.95, 0.7, "Actuator", round_=True, fs=6.8)
    arrow(ax, (11.25, 2.6), (11.6, 2.6))
    arrow(ax, (9.15, 4.0), (10.35, 3.05), rad=-0.2)
    ax.text(10.05, 3.82, "verdict", fontsize=6.2, ha="left")
    arrow(ax, (9.15, 1.25), (10.35, 2.15), rad=0.2)
    ax.text(9.32, 0.98, "committed record,\nread from $2f+1$\nvalidators", fontsize=6.2, ha="left", va="top", linespacing=1.1)
    box(ax, 11.25, 0.2, 1.3, 0.7, "Operator", round_=True, fs=7)
    arrow(ax, (10.9, 2.15), (11.75, 0.9), ls=(0, (3, 2)), lw=0.7, rad=-0.1)
    ax.text(11.62, 1.52, "no verdict\nafter 15 s", fontsize=6.2, ha="left", va="center", linespacing=1.1)
    fig.savefig("fig-paths.pdf")
    plt.close(fig)


# ---------------------------------------------------------------- Figure: latency per cell
def fig_latency():
    # 99th-percentile decision latency in ms of each cell on the cloud hosts (results registry, E16 Oracle rows)
    iso = {
        "Deadline-aware (23 cells)": [33.85, 16.28, 11.43, 8.488, 9.871, 11.04, 11.25, 8.322, 10.51, 10.79, 12.62,
                                      10.35, 10.46, 9.72, 11.81, 9.42, 8.345, 14.21, 9.504, 11.07, 7.595, 11.65, 10.72],
        "Single-engine (2 cells)": [7.176, 12.79],
        "All-ledger (2 cells)": [2967, 3110],
    }
    slow = {
        "Deadline-aware (19 cells)": [2812, 2891, 3578, 7041, 5012, 5052, 6725, 2824, 3005, 4433, 7081, 5025, 6051,
                                      5714, 6515, 5434, 8237, 6514, 2935],
        "Single-engine (2 cells)": [8.623, 13.87],
        "All-ledger (2 cells)": [2102, 2152],
    }
    marks = {"Deadline": ("o", "#2f6db5"), "Single-e": ("s", "#d1642e"), "All-ledg": ("D", "#2a9d7c")}
    fig, axes = plt.subplots(2, 1, figsize=(W, 2.75), sharex=True)
    fig.subplots_adjust(left=0.25, right=0.985, top=0.93, bottom=0.17, hspace=0.42)
    panels = [(axes[0], iso, "Isolation (deadline 16 ms)", [(16, "deadline 16 ms")]),
              (axes[1], slow, "Tap commands and reintegration (deadlines 30 s and 900 s)",
               [(30000, "deadline 30 s"), (20000, "$T$ = 20 s")])]
    for ax, data, title, lines in panels:
        names = list(data)
        for i, name in enumerate(names):
            m, c = marks[name[:8]]
            vals = sorted(data[name])
            # small vertical offsets keep overlapping cells visible
            offs = [((k % 3) - 1) * 0.16 for k in range(len(vals))]
            ax.scatter(vals, [len(names) - 1 - i + o for o in offs], marker=m, s=11, color=c,
                       edgecolors="none", alpha=0.85, zorder=3)
        for xval, lab in lines:
            ax.axvline(xval, color=INK, lw=0.8, ls=(0, (4, 2)), zorder=2)
            ax.text(xval * 1.08 if xval < 25000 else xval * 0.93, -0.42, lab, fontsize=6,
                    ha="left" if xval < 100 else "right", va="center")
        ax.set_xscale("log")
        ax.set_xlim(4, 150000)
        ax.set_ylim(-0.7, len(names) - 0.4)
        ax.set_yticks(range(len(names)))
        ax.set_yticklabels(list(reversed(names)), fontsize=6.6)
        ax.set_title(title, fontsize=6.8, loc="left", pad=3)
        ax.grid(axis="x", which="major", color="#dddddd", lw=0.5, zorder=0)
        for s in ("top", "right", "left"):
            ax.spines[s].set_visible(False)
        ax.tick_params(axis="y", length=0)
        ax.tick_params(axis="x", labelsize=6.6, width=0.6, length=2.5)
        ax.spines["bottom"].set_linewidth(0.6)
    # the two reference lines of the lower panel sit close together: place their labels on opposite sides
    axes[1].texts[0].set_position((30000 * 1.08, -0.42)); axes[1].texts[0].set_ha("left")
    axes[1].texts[1].set_position((20000 * 0.93, -0.42)); axes[1].texts[1].set_ha("right")
    axes[1].set_xticks([10, 100, 1000, 10000])
    axes[1].set_xticklabels(["10 ms", "100 ms", "1 s", "10 s"])
    axes[1].set_xlabel("99th-percentile decision latency of a cell (log scale)", fontsize=6.8)
    fig.savefig("fig-latency.pdf")
    plt.close(fig)


if __name__ == "__main__":
    fig_method()
    fig_misuse()
    fig_model()
    fig_paths()
    fig_latency()
