# Experiment A: Graduated containment with the empirical AWS leak curve

## Why the step-function model is incomplete
In Step 3 (`data/step3_enforce_v3.json`), a session-scoped AWS IAM inline deny does not behave
like a step function:
- Before ~7.5 s, 100% of calls succeed.
- Between 7.5 s and 420 s, ~90–99% of calls are refused, while ~4.8% leak through.
- Polling stops at ~430–480 s (60 s quiet window).

For an attacker calling at rate $v$, the expected number of calls that leak through during
enforcement is:
$$E[\text{leaked calls}] = v \int_0^\infty p_{\text{allow}}(t)\,dt = v \cdot D_{\text{eff}}$$

Fitting piecewise-constant $p_{\text{allow}}(t)$ directly to the 5 trials (7,570 polls in [0, 480) s)
gives **$D_{\text{eff}} = 29.85\text{ s}$** — much larger than first refusal (7.8 s), but much
smaller than the worst-case step-function full block (414.8 s).

## Two-threshold graduated containment ($h_{\text{soft}} < h_{\text{hard}}$)
To solve both the speed bottleneck and the 8-minute undo UX risk:
1. At $S_n \ge h_{\text{soft}}$ (e.g., $\ln 50 \approx 3.91$, benign cap $\le 2\%$): apply soft
   friction — throttle speed $v \to \alpha v$ (or require step-up approval) after delay $D_{\text{soft}}$.
2. At $S_n \ge h_{\text{hard}}$ (e.g., $\ln 1000$ or $\ln 10^5$): trigger the IAM hard deny after
   $D_{\text{detect}} = 8.1\text{ s}$.

## Key measured results (`figures/expA_numbers.txt`, `figures/expA_graduated_race.png`)
Max attacker speed $v_{90}$ for 90% containment before $n_{\text{obj}} = 50$ ($D_{\text{detect}} = 8.1\text{ s}$):
- Step-function baseline ($D = 422.9\text{ s}$): **0.077 calls/s**
- IAM hard-only (empirical leak curve, $D_{\text{eff}} = 29.85\text{ s}$): **0.667 calls/s**
- Inline soft throttle ($\alpha = 0.2$, $D_{\text{soft}} = 0.05\text{ s}$): **3.37 calls/s**
- Inline soft throttle ($\alpha = 0.1$, $D_{\text{soft}} = 0.05\text{ s}$): **7.56 calls/s**
- Inline soft throttle ($\alpha = 0.05$, $D_{\text{soft}} = 0.05\text{ s}$): **12.98 calls/s**
- Async EventBridge throttle ($\alpha = 0.1$, $D_{\text{soft}} = 8.1\text{ s}$): **3.37 calls/s**
- Strict hard threshold ($h_{\text{hard}} = \ln 10^5$, $\alpha = 0.05$): **12.98 calls/s** (same speed
  protection, with **0 / 50,000** benign hard outages vs. 0.034% at $\ln 1000$, and 0.90% benign soft friction).

**Takeaway:** Inline soft throttling buys the 7 minutes AWS IAM needs to finish propagating,
lifting 90% containment from 0.67 to 13.0 calls/s while allowing $h_{\text{hard}}$ to be raised
100x to virtually eliminate 8-minute production outages.
