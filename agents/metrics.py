"""
Real Prometheus instrumentation, shared by the production graph
(agents/graph.py), the healing campaign runner
(agents/healing/eval/healing_eval_live.py), the deception red-team
campaign runner (agents/deception/redteam/run_campaign.py), the
federated training production graph
(agents/perception/federated_training_graph.py), and the ART
adversarial-robustness evaluation (agents/perception/eval/art_eval.py)
-- one place for the metric definitions so every process's /metrics
page uses the same names, not several independently-invented schemas.

Opt-in, matching this project's own established convention for optional
observability/coordination hooks (agents/graph.py's own
commit_to_cometbft_ledger(), gated on COMETBFT_LEDGER_RPC being set):
nothing here starts a server or does anything unless
start_metrics_server() is called explicitly by the caller. Importing
this module has zero side effects.

Rule-1 note (CLAUDE.md's "no consensus in the hard real-time path"):
every call site below is a Counter.inc()/Histogram.observe() -- a plain
in-process, in-memory atomic update, not a network call. The actual
HTTP exposition happens on a separate background thread
start_http_server() spins up, which only serves /metrics when something
scrapes it; it never blocks the caller. Safe to call from inside
act_locally's own hard-real-time path for the same reason
commit_to_cometbft_ledger() is safe to call from log_to_ledger() (an
opt-in, non-blocking side channel), except this one has no network I/O
at all, not even in the best-effort/background sense that one has.
"""
from prometheus_client import Counter, Histogram, Gauge, start_http_server

# --- Production pipeline (agents/graph.py) ---------------------------------

ANOMALY_SCORE = Histogram(
    "daaisa_anomaly_score",
    "Perception Agent anomaly scores, per real telemetry window scored",
    buckets=[0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0],
)
POLICY_VERDICTS = Counter(
    "daaisa_policy_verdicts_total",
    "Governance Agent policy verdicts, by type",
    ["verdict"],
)
ACTIONS_TAKEN = Counter(
    "daaisa_actions_taken_total",
    "Actions the Response Agent actually took, by action type",
    ["action_taken"],
)
PIPELINE_RUNS = Counter(
    "daaisa_pipeline_runs_total",
    "Full perceive->classify->policy_check->act->log runs completed",
)
PIPELINE_LATENCY = Histogram(
    "daaisa_pipeline_latency_seconds",
    "Wall time for one perceive->log run",
    buckets=[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 5],
)
ABSENCE_MONITOR_FLAGS = Counter(
    "daaisa_absence_monitor_flags_total",
    "Real gaps in the Perception Agent's own invocation cadence, by node "
    "(agents/response/absence_monitor.py, wired into perceive() itself -- "
    "a killed/hung/partitioned PA process going dark, not a value it "
    "chose to report)",
    ["node_id"],
)

# --- Healing campaign (agents/healing/eval/healing_eval_live.py) -----------

HEALING_TRIALS = Counter(
    "daaisa_healing_trials_total",
    "Healing campaign trials completed, by real corpus scenario",
    ["scenario"],
)
HEALING_CORRECT = Counter(
    "daaisa_healing_correct_total",
    "Healing campaign trials where verify_clean correctly tracked "
    "skip_isolate (both normal and control runs correct)",
    ["scenario"],
)
HEALING_CURRENT_MAGNITUDE = Gauge(
    "daaisa_healing_current_magnitude",
    "Magnitude fold the running healing campaign is currently on",
    ["scenario"],
)

# --- Deception red-team campaign (agents/deception/redteam/run_campaign.py) -

DECEPTION_TRIALS = Counter(
    "daaisa_deception_trials_total",
    "Red-team reconnaissance trials completed, by outcome",
    ["status"],  # pass | fail | infra_failure
)
DECEPTION_CHECKS_FLAGGED = Counter(
    "daaisa_deception_checks_flagged_total",
    "Fingerprinting checks that flagged the decoy, by check name",
    ["check_name"],
)
DECEPTION_TRIAL_LATENCY = Histogram(
    "daaisa_deception_trial_latency_seconds",
    "Wall time for one full trial (broker/Conpot/HELICS lifecycle + checks)",
    buckets=[10, 30, 60, 120, 300, 600, 1200, 1800, 3600],
)

# --- Federated training (agents/perception/federated_training_graph.py) ----

FEDERATED_ROUNDS = Counter(
    "daaisa_federated_rounds_completed_total",
    "Federated training rounds completed by the production graph",
)
FEDERATED_TRAIN_LATENCY = Histogram(
    "daaisa_federated_train_latency_seconds",
    "Wall time for one run_training node execution (all clients, all rounds in that call)",
    buckets=[1, 5, 15, 30, 60, 120, 300, 600],
)
FEDERATED_GLOBAL_SCORE = Gauge(
    "daaisa_federated_global_score",
    "Most recent global model score (evaluate_global_model) after aggregation",
)
FEDERATED_LEDGER_COMMITS = Counter(
    "daaisa_federated_ledger_commits_total",
    "Federated training graph runs, by whether the ledger commit actually happened",
    ["committed"],  # "true" | "false"
)


# --- ART adversarial-robustness eval (agents/perception/eval/art_eval.py) --

ART_SEEDS_COMPLETED = Counter(
    "daaisa_art_seeds_completed_total",
    "ART eval seeds fully completed (clean+poisoned+recovery all trained and scored)",
)
ART_SEED_LATENCY = Histogram(
    "daaisa_art_seed_latency_seconds",
    "Wall time for one seed's clean+poisoned+recovery training/scoring, combined",
    buckets=[300, 600, 900, 1200, 1500, 1800, 2400, 3000],
)
ART_CLEAN_SCORE = Gauge("daaisa_art_clean_score", "Most recent seed's clean-model eTaPR")
ART_POISONED_SCORE = Gauge("daaisa_art_poisoned_score", "Most recent seed's poisoned-model eTaPR")
ART_RECOVERY_SCORE = Gauge("daaisa_art_recovery_score", "Most recent seed's fine-tuned-recovery eTaPR")


def start_metrics_server(port: int) -> None:
    """Starts the /metrics HTTP endpoint on a background thread. Call
    once, near process start. Safe to call from a short-lived script
    (the campaign runners, agents/smoke_test.py) since the thread is a
    daemon and exits with the process."""
    start_http_server(port)
