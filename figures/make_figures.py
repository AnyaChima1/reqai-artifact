"""Draws the figures of the paper with matplotlib. Run: python3 make_figures.py"""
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
    fig, ax = canvas(W, 1.95, 12.6, 3.9)
    steps = [
        ("Step 1", "Elicit the\nrequirements",
         "operating policy,\nratings and standards,\nIETF draft, M1 and M2", "requirements with\ntheir sources"),
        ("Step 2", "Specify the\nrequirement records",
         "requirements, tiers,\ndeadline of each\naction class", "records with their\ndeadline classes"),
        ("Step 3", "Derive the\nplacement",
         "deadline $d$ of each\naction class,\nledger threshold $T$",
         "placement and\ncomplete records"),
        ("Step 4", "Refine each path\ninto requirements",
         "placement and\nfault assumption\nof each record", "enforcement\nrequirements\n(AR-15 to AR-23)"),
        ("Step 5", "Trace requirements\nto checks",
         "all requirements,\npolicy rules,\ncomponents", "check for each\nrequirement and\ndecision table"),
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
    xa, xb, yb = x0, x0 + 5 * bw + 4 * gap, 3.52
    ax.add_line(Line2D([xa, xa, xb, xb], [yb - 0.1, yb, yb, yb - 0.1], color=GREY, lw=0.6))
    ax.text((xa + xb) / 2, yb + 0.16, "carried out by the requirements engineer, with the substation owner in Step 1",
            ha="center", va="center", fontsize=6.4, color=GREY)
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
    """Roles, components and artefacts of the site, as a UML class diagram."""
    fig, ax = canvas(W, 2.85, 12.6, 5.7)
    FS = 6.4
    C1, C2, C3, C4, C5 = 0.05, 2.55, 5.25, 7.9, 10.87      # left edge of the five columns
    W1, W2, W3, W4, W5 = 1.7, 1.85, 1.85, 2.15, 1.68
    R1, R2, R3, R4 = 5.55, 3.2, 1.95, 0.95               # top edge of the four rows

    def role(x, y, w, name):
        return klass(ax, x, y, w, "«role»\n" + name, th=0.56, fs=FS)

    def k(x, y, w, title, attrs=(), **kw):
        return klass(ax, x, y, w, title, attrs, ah=0.27, fs=FS, **kw)

    def lab(x, y, text, ha="center"):
        ax.text(x, y, text, fontsize=5.8, style="italic", ha=ha, va="center", zorder=4)

    def line(pts):
        xs, ys = zip(*pts)
        ax.add_line(Line2D(xs, ys, color=INK, lw=0.8, zorder=1))

    # row 1: what is specified
    own = role(C1, R1, W1, "Substation owner")
    ast = k(C2, R1, W2, "Asset", ["rating"])
    act = k(C3, R1, W3, "Action class", ["deadline $d$"])
    req = k(C4, R1, W4, "Authority\nrequirement",
            ["tier", "deadline class", "fault assumption", "deadline-miss response"], shaded=(1, 2, 3), th=0.56)
    aut = role(C5, R1, W5, "Policy authority")
    pol = k(C5, 4.45, W5, "Policy version")
    # row 2: what happens to a proposal
    agt = k(C1, R2, W1, "Agent")
    pro = k(C2, R2, W2, "Proposal", ["threat confidence"])
    enf = k(C3, R2, W3, "Enforcement\ncomponent", th=0.56)
    ver = k(C4, R2, W4, "Verdict")
    dis = k(C5, R2, W5, "Dispatch")
    # row 3 and row 4: who checks and who executes
    opr = role(C1, R3, W1, "Operator")
    apr = k(C2, R3, W2, "Approval")
    spe = k(C3, R3, W3, "Site policy engine")
    led = k(C4, R3, 1.2, "Ledger")
    atr = k(11.45, R3, 1.1, "Actuator")
    sig = k(C2, R4, W2, "Signer")
    val = k(C4, R4, 1.2, "Validator")

    # row 1 associations
    y = R1 - 0.21
    line([(C1 + W1, y), (C2, y)]);            lab((C1 + W1 + C2) / 2, y + 0.13, "rates ▸")
    line([(C2 + W2, y), (C3, y)]);            lab((C2 + W2 + C3) / 2, y + 0.13, "◂ acts on")
    line([(C3 + W3, y), (C4, y)]);            lab((C3 + W3 + C4) / 2, y + 0.13, "◂ governs")
    line([(C5 + W5 / 2, aut[1]), (C5 + W5 / 2, 4.45)]);   lab(C5 + W5 / 2 + 0.08, 4.72, "signs ▾", ha="left")
    yp = 4.45 - 0.21
    line([(C4 + W4, yp), (C5, yp)]);          lab((C4 + W4 + C5) / 2, yp + 0.13, "◂ encodes")
    # row 2 associations
    y = R2 - 0.21
    line([(C1 + W1, y), (C2, y)]);            lab((C1 + W1 + C2) / 2, y + 0.13, "submits ▸")
    line([(C2 + W2, y), (C3, y)]);            lab((C2 + W2 + C3) / 2, y + 0.13, "◂ checks")
    line([(C3 + W3, y), (C4, y)]);            lab((C3 + W3 + C4) / 2, y + 0.13, "issues ▸")
    line([(C4 + W4, y), (C5, y)]);            lab((C4 + W4 + C5) / 2, y + 0.13, "◂ reads")
    # a proposal names an asset and an action class
    line([(C2 + 0.6, R2), (C2 + 0.6, ast[1])]);           lab(C2 + 0.68, 3.95, "names ▴", ha="left")
    line([(C2 + W2 - 0.25, R2), (C2 + W2 - 0.25, 3.72), (C3 + 0.5, 3.72), (C3 + 0.5, act[1])])
    lab(C3 + 0.58, 4.05, "names ▴", ha="left")
    # an enforcement component evaluates the policy version
    line([(C3 + W3 - 0.3, R2), (C3 + W3 - 0.3, 3.5), (C5 + W5 / 2, 3.5), (C5 + W5 / 2, pol[1])])
    lab(9.6, 3.62, "evaluates ▸")
    # dispatch drives the actuator
    line([(12.0, dis[1]), (12.0, R3)]);       lab(11.92, 2.36, "drives ▾", ha="right")
    # the operator signs an approval for a proposal, and the signer checks the approval
    y = R3 - 0.28
    line([(C1 + W1, y), (C2, y)]);            lab((C1 + W1 + C2) / 2, y + 0.13, "signs ▸")
    line([(C2 + 0.6, R3), (C2 + 0.6, pro[1])]);           lab(C2 + 0.68, 2.2, "for ▴", ha="left")
    line([(C2 + 0.6, apr[1]), (C2 + 0.6, R4)]);           lab(C2 + 0.68, 1.24, "checks ▴", ha="left")
    # generalisation: the site policy engine and the ledger are enforcement components
    yj, xs_, xl = 2.2, C3 + W3 / 2, C4 + 0.6
    line([(xs_, R3), (xs_, enf[1] - 0.22)])
    line([(xs_, yj), (xl, yj), (xl, R3)])
    ax.add_patch(Polygon([(xs_, enf[1]), (xs_ - 0.13, enf[1] - 0.22), (xs_ + 0.13, enf[1] - 0.22)], closed=True,
                         fc="white", ec=INK, lw=0.8, zorder=3))
    # composition: the ledger consists of validators
    d = 0.1
    ax.add_patch(Polygon([(xl, led[1]), (xl + d, led[1] - d * 1.4), (xl, led[1] - d * 2.8),
                          (xl - d, led[1] - d * 1.4)], closed=True, fc=INK, ec=INK, lw=0.8, zorder=3))
    line([(xl, led[1] - d * 2.8), (xl, R4)])
    ax.text(xl + 0.72, R4 - 0.21, "$n \\geq 3f+1$", fontsize=5.8, ha="left", va="center")
    # the signer submits requests to the ledger
    ys = R4 - 0.21
    line([(C2 + W2, ys), (7.6, ys), (7.6, R3 - 0.21), (C4, R3 - 0.21)])
    lab(6.05, ys + 0.13, "submits requests to ▸")
    # dispatch escalates to the operator
    line([(11.1, dis[1]), (11.1, 0.2), (C1 + W1 / 2, 0.2), (C1 + W1 / 2, opr[1])])
    lab(6.05, 0.32, "◂ escalates to")
    # legend
    ax.add_patch(Rectangle((0.08, 4.0), 0.3, 0.2, fc=SHADE, ec="none"))
    ax.text(0.46, 4.1, "field that the\nscheme adds", fontsize=5.8, va="center", linespacing=1.05)
    fig.savefig("fig-model.pdf")
    plt.close(fig)


# ---------------------------------------------------------------- Figure: enforcement process (BPMN)
def _flow(ax, pts, ls="-", lw=0.8):
    """Orthogonal sequence flow through the points, with an arrowhead at the last one."""
    xs, ys = zip(*pts[:-1]) if len(pts) > 2 else ((), ())
    if len(pts) > 2:
        ax.add_line(Line2D(xs, ys, color=INK, lw=lw, linestyle=ls, zorder=3, solid_capstyle="butt"))
    arrow(ax, pts[-2], pts[-1], lw=lw, ls=ls, ms=6)


def _event(ax, x, y, kind="start", r=0.15):
    ax.add_patch(Circle((x, y), r, fc="white", ec=INK, lw=2.0 if kind == "end" else 0.8, zorder=5))
    if kind == "timer":
        ax.add_patch(Circle((x, y), r * 0.7, fc="white", ec=INK, lw=0.6, zorder=6))
        ax.add_line(Line2D([x, x], [y, y + r * 0.5], color=INK, lw=0.6, zorder=7))
        ax.add_line(Line2D([x, x + r * 0.42], [y, y], color=INK, lw=0.6, zorder=7))


def _gateway(ax, x, y, r=0.23):
    ax.add_patch(Polygon([(x - r, y), (x, y + r), (x + r, y), (x, y - r)], closed=True, fc="white", ec=INK,
                         lw=0.8, zorder=4))
    q = r * 0.38
    ax.add_line(Line2D([x - q, x + q], [y - q, y + q], color=INK, lw=0.9, zorder=5))
    ax.add_line(Line2D([x - q, x + q], [y + q, y - q], color=INK, lw=0.9, zorder=5))


def fig_paths():
    """The enforcement process in BPMN: one lane per component, one timer for the deadline-miss responses."""
    fig, ax = canvas(W, 3.0, 12.6, 6.0)
    LOCAL, LEDGER = "#e6eef9", "#fbeee6"
    lanes = [("Agent", "white", 0.95), ("Site engine", LOCAL, 0.9), ("Signer", LEDGER, 0.9),
             ("Validators", LEDGER, 0.95), ("Dispatch", "white", 1.25), ("Operator", "white", 0.9)]
    X0, X1, y = 0.5, 12.5, 5.93
    mid, top, bot = {}, {}, {}
    for name, fc, h in lanes:
        y -= h
        ax.add_patch(Rectangle((X0, y), X1 - X0, h, fc=fc, ec=INK, lw=0.7, zorder=0))
        ax.add_patch(Rectangle((0.1, y), X0 - 0.1, h, fc="white", ec=INK, lw=0.7, zorder=0))
        ax.text((0.1 + X0) / 2, y + h / 2, name, rotation=90, ha="center", va="center", fontsize=5.7)
        mid[name], top[name], bot[name] = y + h / 2, y + h, y
    th = 0.58                                   # task height

    def task(x, yc, w, text):
        box(ax, x, yc - th / 2, w, th, text, round_=True, fs=6.2, zorder=4)

    def note(x, yy, text, ha="left", va="center"):
        ax.text(x, yy, text, fontsize=5.5, color=GREY, ha=ha, va=va, zorder=6, linespacing=1.05)

    def lab(x, yy, text, ha="center", va="center"):
        ax.text(x, yy, text, fontsize=5.9, ha=ha, va=va, zorder=6, linespacing=1.05)

    A = mid["Agent"] - 0.1
    E, S, V, O = mid["Site engine"], mid["Signer"], mid["Validators"], mid["Operator"]
    D = bot["Dispatch"] + 0.45
    # agent lane: detect, propose, placement gateway
    _event(ax, 0.85, A)
    task(1.2, A, 1.7, "Detect an attack,\npropose an action")
    _flow(ax, [(1.0, A), (1.2, A)])
    _gateway(ax, 3.3, A)
    _flow(ax, [(2.9, A), (3.07, A)])
    lab(3.85, A - 0.3, "placement of the action class", ha="left")
    note(6.33, A - 0.3, "AR-03")
    # no placement: refused
    yr = A + 0.36
    _event(ax, 12.2, yr, "end", r=0.11)
    _flow(ax, [(3.3, A + 0.23), (3.3, yr), (12.09, yr)])
    lab(3.62, yr - 0.13, "no deadline, no placement: refused", ha="left", va="center")
    note(6.65, yr - 0.13, "AR-13")
    # local path
    task(4.0, E, 1.8, "Decide on\nthe proposal")
    _flow(ax, [(3.53, A), (3.75, A), (3.75, E), (4.0, E)])
    lab(3.66, E - 0.2, "$d<T$")
    note(5.9, E - 0.15, "AR-04 to AR-07, AR-15, AR-20")
    ax.text(X1 - 0.1, top["Site engine"] - 0.14, "local path", fontsize=5.9, style="italic", ha="right", va="center")
    # ledger path
    task(4.0, S, 1.8, "Check approvals,\nsubmit the request")
    _flow(ax, [(3.3, A - 0.23), (3.3, S), (4.0, S)])
    lab(3.38, S + 0.14, "$d\\geq T$", ha="left")
    _flow(ax, [(4.5, E - th / 2), (4.5, S + th / 2)], ls=(0, (3, 2)), lw=0.7)
    lab(4.58, E - th / 2 - 0.08, "policy version", ha="left")
    note(5.9, S - 0.15, "AR-08")
    ax.text(X1 - 0.1, top["Signer"] - 0.14, "ledger path", fontsize=5.9, style="italic", ha="right", va="center")
    task(6.2, V, 2.75, "Evaluate the policy, commit the\nverdict of $2f+1$ validators")
    _flow(ax, [(5.8, S), (7.5, S), (7.5, V + th / 2)])
    note(6.2, V - th / 2 - 0.1, "AR-09 to AR-12, AR-18, AR-19")
    # dispatch: await the verdict, then execute, refuse or escalate
    task(8.8, D, 1.45, "Await\nthe verdict")
    _flow(ax, [(8.95, V), (9.4, V), (9.4, D + th / 2)])
    _flow(ax, [(5.8, E), (9.95, E), (9.95, D + th / 2)])
    lab(7.6, E + 0.12, "verdict")
    note(8.72, D, "AR-16,\nAR-17", ha="right")
    _gateway(ax, 10.72, D)
    _flow(ax, [(10.25, D), (10.49, D)])
    task(11.2, D, 0.75, "Execute")
    _flow(ax, [(10.95, D), (11.2, D)])
    lab(10.8, D + 0.38, "allow", ha="left")
    _event(ax, 12.2, D, "end", r=0.11)
    _flow(ax, [(11.95, D), (12.09, D)])
    yd = D + 0.58
    _event(ax, 12.2, yd, "end", r=0.11)
    _flow(ax, [(10.72, D + 0.23), (10.72, yd), (12.09, yd)])
    lab(11.45, yd + 0.11, "deny: refused")
    # deadline-miss responses: timer on the wait, escalation to the operator
    _event(ax, 9.0, D - th / 2, "timer", r=0.14)
    task(10.0, O, 1.85, "Approve or refuse\nthe proposal")
    _flow(ax, [(9.0, D - th / 2 - 0.14), (9.0, O), (10.0, O)])
    lab(8.88, O + 0.1, "no verdict within 1 s (local path)\nor 15 s (ledger path)", ha="right")
    note(8.88, O - 0.27, "AR-22", ha="right")
    _flow(ax, [(10.72, D - 0.23), (10.72, O + th / 2)])
    lab(10.8, bot["Dispatch"] + 0.08, "escalate", ha="left")
    _event(ax, 12.2, O, "end", r=0.11)
    _flow(ax, [(11.85, O), (12.09, O)])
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
