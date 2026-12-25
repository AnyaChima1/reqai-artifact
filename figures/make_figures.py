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
        return klass(ax, x, y, w, "«role»\n" + name, th=0.56, fs=6.0)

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
    line([(C2 + W2, y), (C3, y)]);            ax.text((C2 + W2 + C3) / 2, y + 0.13, "supports ▸", fontsize=5.1, style="italic", ha="center", va="center")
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
    # the signer flags proposals for review
    line([(C2 + 0.9, sig[1]), (C2 + 0.9, 0.2), (C1 + W1 / 2, 0.2), (C1 + W1 / 2, opr[1])])
    lab(2.04, 0.32, "◂ escalates to")
    line([(C2+W2-0.18,sig[1]),(C2+W2-0.18,0.2),(11.1,0.2),(11.1,dis[1])])
    lab(7.4,0.32,"sends signed request on allow ▸")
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
    """BPMN for a proposal. A review signal ends the current request."""
    fig,ax=canvas(W,3.54,12.6,7.08)
    lanes=[("Agent",7.02,6.12,"white"),("Signer",6.12,4.62,"#fbf2e7"),
           ("Site engine",4.62,3.48,"#e6eef9"),("Validators",3.48,2.30,"#fbf2e7"),
           ("Dispatch",2.30,1.10,"white"),("Operator",1.10,0.06,"white")]
    for name,y1,y0,col in lanes:
        ax.add_patch(Rectangle((.5,y0),12,y1-y0,fc=col,ec=INK,lw=.65))
        ax.add_patch(Rectangle((.08,y0),.42,y1-y0,fc='white',ec=INK,lw=.65))
        ax.text(.29,(y1+y0)/2,name,rotation=90,ha='center',va='center',fontsize=5.8)
    def task(x,y,w,t):
        box(ax,x-w/2,y-.30,w,.60,t,round_=True,fs=6.3,zorder=4)
    def tag(x,y,t):
        ax.text(x,y,t,ha='center',va='center',color='#374450',fontsize=5.7,zorder=8)
    def go(*pts):_flow(ax,pts)
    def end(x,y):_event(ax,x,y,'end',.12)
    _event(ax,.89,6.56)
    task(2.25,6.56,1.77,"Propose action\nand target")
    go((1.04,6.56),(1.36,6.56))
    task(2.25,5.35,2.47,"Check class, target\nand any approval")
    tag(2.25,4.86,"AR-13, AR-25, AR-08")
    go((2.25,6.26),(2.25,5.65))
    _gateway(ax,3.99,5.35)
    go((3.49,5.35),(3.76,5.35))
    end(3.99,5.91)
    go((3.99,5.58),(3.99,5.79))
    tag(4.76,5.91,"Fail → deny")
    go((3.99,5.12),(3.99,4.36))
    task(3.99,4.06,2.76,"Supply version and, for\nisolation, local verdict")
    tag(1.62,4.13,"AR-04–07")
    tag(1.62,3.88,"AR-15, AR-20")
    _gateway(ax,6.13,4.06)
    go((5.37,4.06),(5.90,4.06))
    tag(6.70,4.43,"AR-03")
    go((6.13,4.29),(6.13,5.35),(8.03,5.35))
    tag(7.11,5.55,"Local  d < T")
    go((6.13,3.83),(6.13,3.18))
    tag(5.09,3.64,"Ledger  d ≥ T")
    task(6.13,2.88,2.72,"Check policy and\ncommit verdict")
    tag(1.70,2.99,"AR-09–12, AR-18–19")
    tag(1.70,2.73,"AR-23")
    go((7.49,2.88),(8.26,2.88),(8.26,5.12))
    _gateway(ax,8.26,5.35)
    _gateway(ax,9.37,5.35)
    go((8.49,5.35),(9.14,5.35))
    tag(8.82,5.61,"Verdict")
    end(9.37,5.91)
    go((9.37,5.58),(9.37,5.79))
    tag(9.95,5.91,"Deny")
    go((9.6,5.35),(10.63,5.35))
    tag(10.08,5.55,"Allow")
    task(11.44,5.35,1.62,"Sign\nrequest")
    go((11.44,5.05),(11.44,2.00))
    task(10.95,1.70,2.61,"Recheck target, version\nand any ledger record")
    tag(10.86,1.26,"AR-16, AR-17, AR-25")
    go((9.645,1.70),(8.49,1.70))
    _gateway(ax,8.26,1.70)
    go((8.26,1.93),(8.26,2.10),(7.22,2.10))
    end(7.1,2.10)
    tag(6.48,2.10,"Fail")
    go((8.03,1.70),(7.23,1.70))
    tag(7.63,1.89,"Pass")
    task(6.39,1.61,1.68,"Dispatch\ncommand")
    go((5.55,1.61),(5.38,1.61))
    end(5.26,1.61)
    for x,y,t in [(3.16,3.76,"1 s"),(4.95,2.58,"15 s")]:
        _event(ax,x,y,"timer",.139)
        tag(x+.42,y-.145,t)
        go((x,y-.14),(x,.91))
    task(4.03,.61,3.28,"Receive request for review")
    go((9.37,5.12),(9.37,.61),(5.67,.61))
    tag(10.13,4.92,"Escalate")
    tag(1.14,.61,"AR-22")
    go((2.39,.61),(2.04,.61))
    end(1.92,.61)
    tag(7.95,6.57,"Timers mark how long the signer waits. A refusal or escalation ends the request.")
    fig.savefig("fig-paths.pdf")
    plt.close(fig)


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
    fig_model()
    fig_paths()
