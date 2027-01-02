//! What a probe item came to, and whether the job is green. No operating system calls, so it is tested on any machine:
//! `rustc --edition 2024 --test probes/macos/verdict.rs`.
//!
//! Three answers, never two: `yes`, `no` and `could-not-run`. An answer counts only when every guard held. A guard is either a
//! control that MUST fail (the same reading against something that cannot satisfy it) or a reference that MUST succeed (the same
//! reading against something known to satisfy it). A control that passes means the reading cannot say no, so the answer is
//! thrown away and reported as `could-not-run`. A `could-not-run`, or a required item that never reported, turns the job red.
//!
//! A fourth word, `observed`, is for something seen where nothing shows the opposite could have been seen. It is neither a yes
//! nor a no, and still needs its references to hold.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Yes,
    No,
    CouldNotRun,
    /// Something was seen, and no control shows the opposite could have been seen: neither a yes nor a no.
    Observed,
}

impl Answer {
    pub fn word(self) -> &'static str {
        match self {
            Answer::Yes => "yes",
            Answer::No => "no",
            Answer::CouldNotRun => "could-not-run",
            Answer::Observed => "observed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Must {
    Fail,
    Succeed,
}

#[derive(Clone, Debug)]
pub struct Guard {
    pub must: Must,
    pub what: String,
    /// What the reading did when the guard ran it.
    pub succeeded: bool,
    pub saw: String,
}

impl Guard {
    pub fn held(&self) -> bool {
        self.succeeded == (self.must == Must::Succeed)
    }
}

#[derive(Clone, Debug)]
pub struct Item {
    pub id: String,
    measured: Answer,
    pub evidence: Vec<String>,
    pub guards: Vec<Guard>,
    observed: bool,
    voided: bool,
}

impl Item {
    pub fn new(id: &str) -> Item {
        Item { id: id.to_string(), measured: Answer::CouldNotRun, evidence: Vec::new(), guards: Vec::new(), observed: false, voided: false }
    }

    pub fn note(&mut self, text: impl Into<String>) {
        self.evidence.push(text.into());
    }

    pub fn answer(&mut self, yes: bool) {
        self.measured = if yes { Answer::Yes } else { Answer::No };
    }

    pub fn could_not_run(&mut self, why: impl Into<String>) {
        self.voided = true;
        self.evidence.push(format!("could not run: {}", why.into()));
    }

    pub fn control(&mut self, what: &str, succeeded: bool, saw: impl Into<String>) {
        self.guards.push(Guard { must: Must::Fail, what: what.to_string(), succeeded, saw: saw.into() });
    }

    pub fn reference(&mut self, what: &str, succeeded: bool, saw: impl Into<String>) {
        self.guards.push(Guard { must: Must::Succeed, what: what.to_string(), succeeded, saw: saw.into() });
    }

    /// Report what was seen as an observation: no control is asked for, and the answer is never yes or no.
    pub fn observe(&mut self) {
        self.observed = true;
        self.measured = Answer::Observed;
    }

    /// The answer that counts: the measured one, if at least one control ran and every guard held.
    pub fn settled(&self) -> Answer {
        let controlled = self.guards.iter().any(|g| g.must == Must::Fail);
        // an observation needs something to stand on in place of the control
        let guarded = if self.observed { !self.guards.is_empty() } else { controlled };
        if !self.voided && guarded && self.guards.iter().all(Guard::held) { self.measured } else { Answer::CouldNotRun }
    }
}

/// The transcript of every required item, and the exit status of the run.
pub fn render(required: &[&str], items: &[Item]) -> (String, i32) {
    let mut out = String::new();
    let mut red = Vec::new();
    for id in required {
        let found: Vec<&Item> = items.iter().filter(|i| i.id == *id).collect();
        out.push_str(&format!("\n== {id}\n"));
        let answer = match found.as_slice() {
            [item] => {
                for e in &item.evidence {
                    out.push_str(&format!("  evidence: {e}\n"));
                }
                for g in &item.guards {
                    let kind = if g.must == Must::Fail { "control (must fail)" } else { "reference (must succeed)" };
                    let held = if g.held() { "held" } else { "BROKEN" };
                    let did = if g.succeeded { "succeeded" } else { "failed" };
                    out.push_str(&format!("  {kind}: {} -> {did}, {held}: {}\n", g.what, g.saw));
                }
                if !item.observed && !item.guards.iter().any(|g| g.must == Must::Fail) {
                    out.push_str("  no control ran, so no answer counts\n");
                }
                item.settled()
            }
            [] => {
                out.push_str("  nothing reported this item\n");
                Answer::CouldNotRun
            }
            _ => {
                out.push_str("  this item was reported more than once\n");
                Answer::CouldNotRun
            }
        };
        out.push_str(&format!("RESULT {id}: {}\n", answer.word()));
        if answer == Answer::CouldNotRun {
            red.push(*id);
        }
    }
    let stray: Vec<&str> = items.iter().map(|i| i.id.as_str()).filter(|i| !required.contains(i)).collect();
    out.push_str("\n== summary\n");
    for id in required {
        let line = out.lines().find(|l| l.starts_with(&format!("RESULT {id}: "))).unwrap_or_default().to_string();
        out.push_str(&format!("{}\n", line.trim_start_matches("RESULT ")));
    }
    if !stray.is_empty() {
        out.push_str(&format!("RED: items nobody required: {}\n", stray.join(", ")));
    }
    if !red.is_empty() {
        out.push_str(&format!("RED: could not run: {}\n", red.join(", ")));
    }
    let failed = required.is_empty() || !red.is_empty() || !stray.is_empty();
    out.push_str(if failed { "PROBE FAILED\n" } else { "PROBE COMPLETE: every item was answered\n" });
    (out, i32::from(failed))
}

/// Whether signalling by token is safe, only when both the delivery and the stale-token test ran.
pub fn signal_answer(delivered: Option<bool>, stale_refused: Option<bool>) -> Option<bool> {
    Some(delivered? & stale_refused?)
}

/// What a tool's exit says: `Some(true)` for 0, `Some(false)` for one of its own "no" statuses, `None` for anything else (a
/// timeout, a signal, a usage error), which is no answer at all.
pub fn tool_says(code: Option<i32>, no_codes: &[i32]) -> Option<bool> {
    match code? {
        0 => Some(true),
        c if no_codes.contains(&c) => Some(false),
        _ => None,
    }
}

/// What `ps -o uid=,stat= -p PID` said about one process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ps {
    Running { uid: String, stat: String },
    Zombie,
    NoSuchProcess,
    CouldNotAsk(String),
}

/// `code` is `None` when `ps` did not finish or could not be started. "No such process" is exit 1 with nothing said, only.
pub fn read_ps(code: Option<i32>, output: &str) -> Ps {
    let words: Vec<&str> = output.split_whitespace().collect();
    match (code, words.as_slice()) {
        (Some(1), []) => Ps::NoSuchProcess,
        (Some(0), [uid, stat]) if uid.parse::<u32>().is_ok() => {
            if stat.starts_with('Z') { Ps::Zombie } else { Ps::Running { uid: uid.to_string(), stat: stat.to_string() } }
        }
        _ => Ps::CouldNotAsk(format!("ps exit {code:?}: {}", output.trim())),
    }
}

/// The helpers still running (a zombie has exited). `Err` when any of them could not be asked about.
pub fn survivors(reads: &[(String, Ps)]) -> Result<Vec<String>, String> {
    let mut left = Vec::new();
    for (name, read) in reads {
        match read {
            Ps::Running { .. } => left.push(name.clone()),
            Ps::Zombie | Ps::NoSuchProcess => {}
            Ps::CouldNotAsk(why) => return Err(format!("{name}: {why}")),
        }
    }
    Ok(left)
}

/// Whether a failed exchange over the pipe is the browser's doing (it closed its end). A timeout or a `poll` error is not: the
/// probe could not measure.
pub fn browser_broke_off(error: &str) -> bool {
    error.starts_with("the pipe closed") || error.starts_with("write:")
}

/// Whether the sandbox is on, from `(--type, sandbox_check)` of each child. Renderers and the GPU process count, utility
/// services and the zygote do not. `Err` when no renderer or no GPU process was seen, or a `sandbox_check` that counts failed.
pub fn sandbox_answer(children: &[(String, i32)]) -> Result<bool, String> {
    let counted: Vec<&(String, i32)> = children.iter().filter(|c| c.0 == "renderer" || c.0 == "gpu-process").collect();
    if !counted.iter().any(|c| c.0 == "renderer") {
        return Err("no renderer process was found".to_string());
    }
    if !counted.iter().any(|c| c.0 == "gpu-process") {
        return Err("no GPU process was found".to_string());
    }
    if let Some(bad) = counted.iter().find(|c| c.1 != 0 && c.1 != 1) {
        return Err(format!("sandbox_check returned {} for a {}", bad.1, bad.0));
    }
    Ok(counted.iter().all(|c| c.1 == 1))
}

/// The argument vector out of a `KERN_PROCARGS2` buffer: a native `int` argc, the executable path, NUL padding, then `argc`
/// NUL-terminated arguments, then the environment. `None` when the buffer does not hold all `argc` arguments.
pub fn parse_procargs2(buf: &[u8]) -> Option<Vec<Vec<u8>>> {
    let argc = i32::from_ne_bytes(buf.get(..4)?.try_into().ok()?);
    let argc = usize::try_from(argc).ok()?;
    let rest = &buf[4..];
    let path_end = rest.iter().position(|b| *b == 0)?;
    let rest = &rest[path_end..];
    let mut rest = &rest[rest.iter().position(|b| *b != 0)?..];
    let mut args = Vec::new();
    for _ in 0..argc {
        let end = rest.iter().position(|b| *b == 0)?;
        args.push(rest[..end].to_vec());
        rest = &rest[end + 1..];
    }
    Some(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good(id: &str, yes: bool) -> Item {
        let mut i = Item::new(id);
        i.answer(yes);
        i.control("reading a thing that is not there", false, "refused");
        i
    }

    #[test]
    fn yes_and_no_with_a_failing_control_are_answers_and_green() {
        let (text, code) = render(&["a", "b"], &[good("a", true), good("b", false)]);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("RESULT a: yes") && text.contains("RESULT b: no"), "{text}");
    }

    #[test]
    fn could_not_run_is_distinct_from_no_and_red() {
        let mut i = good("a", false);
        i.could_not_run("no browser");
        let (text, code) = render(&["a"], &[i]);
        assert_eq!(code, 1);
        assert!(text.contains("RESULT a: could-not-run") && text.contains("no browser"), "{text}");
    }

    #[test]
    fn a_control_that_passes_voids_the_answer() {
        for yes in [true, false] {
            let mut i = good("a", yes);
            i.control("pid that does not exist", true, "it answered");
            assert_eq!(i.settled(), Answer::CouldNotRun);
            assert_eq!(render(&["a"], &[i]).1, 1);
        }
    }

    #[test]
    fn a_reference_that_fails_voids_the_answer() {
        let mut i = good("a", false);
        i.reference("a known good file", false, "rejected too");
        assert_eq!(i.settled(), Answer::CouldNotRun);
    }

    #[test]
    fn an_answer_with_no_control_does_not_count() {
        let mut i = Item::new("a");
        i.answer(true);
        i.reference("known good", true, "ok");
        assert_eq!(i.settled(), Answer::CouldNotRun);
    }

    #[test]
    fn an_item_nobody_answered_or_reported_is_red() {
        let mut silent = Item::new("a");
        silent.control("x", false, "");
        assert_eq!(silent.settled(), Answer::CouldNotRun);
        let (text, code) = render(&["a", "a-longer"], &[good("a-longer", true)]);
        assert_eq!(code, 1);
        assert!(text.contains("RESULT a: could-not-run"), "{text}");
        assert_eq!(render(&[], &[]).1, 1, "a run that requires nothing proves nothing");
        assert_eq!(render(&["a"], &[good("a", true), good("a", false)]).1, 1, "one item, one report");
        assert_eq!(render(&["a"], &[good("a", true), good("stray", true)]).1, 1);
    }

    #[test]
    fn a_later_answer_does_not_undo_could_not_run() {
        let mut i = good("a", true);
        i.could_not_run("the control did not start");
        i.answer(true);
        assert_eq!(i.settled(), Answer::CouldNotRun);
        i.reference("r", true, "");
        i.observe();
        assert_eq!(i.settled(), Answer::CouldNotRun);
    }

    #[test]
    fn an_observation_is_neither_yes_nor_no_and_needs_its_references() {
        let mut i = Item::new("a");
        i.reference("the attribute is there", true, "it is");
        i.observe();
        let (text, code) = render(&["a"], &[i.clone()]);
        assert_eq!((i.settled(), code), (Answer::Observed, 0), "{text}");
        assert!(text.contains("RESULT a: observed"), "{text}");
        i.reference("another", false, "gone");
        assert_eq!(i.settled(), Answer::CouldNotRun);
        let mut i = Item::new("a");
        i.observe();
        assert_eq!(i.settled(), Answer::CouldNotRun, "an observation with nothing guarding it");
        let mut i = Item::new("a");
        i.reference("known", true, "");
        i.observe();
        i.could_not_run("timed out");
        assert_eq!(i.settled(), Answer::CouldNotRun);
    }

    #[test]
    fn the_signal_is_not_answered_until_the_stale_token_was_tried() {
        assert_eq!(signal_answer(Some(true), None), None);
        assert_eq!(signal_answer(Some(false), None), None);
        assert_eq!(signal_answer(None, Some(true)), None);
        assert_eq!(signal_answer(Some(true), Some(true)), Some(true));
        assert_eq!(signal_answer(Some(true), Some(false)), Some(false));
        assert_eq!(signal_answer(Some(false), Some(true)), Some(false));
    }

    #[test]
    fn a_tool_that_timed_out_or_broke_says_nothing() {
        assert_eq!(tool_says(Some(0), &[3]), Some(true));
        assert_eq!(tool_says(Some(3), &[3]), Some(false));
        assert_eq!(tool_says(Some(2), &[3]), None);
        assert_eq!(tool_says(None, &[3]), None);
    }

    #[test]
    fn ps_that_could_not_answer_is_not_a_process_that_is_gone() {
        assert_eq!(read_ps(Some(0), "  501 S+  \n"), Ps::Running { uid: "501".into(), stat: "S+".into() });
        assert_eq!(read_ps(Some(0), "501 Z<\n"), Ps::Zombie);
        assert_eq!(read_ps(Some(1), "\n"), Ps::NoSuchProcess);
        for (code, output) in [(None, ""), (Some(1), "ps: illegal option"), (Some(2), ""), (Some(0), ""), (Some(0), "garbage")] {
            assert!(matches!(read_ps(code, output), Ps::CouldNotAsk(_)), "{code:?} {output:?}");
        }
        let gone = ("1".to_string(), Ps::NoSuchProcess);
        let dead = ("2".to_string(), Ps::Zombie);
        let alive = ("3".to_string(), Ps::Running { uid: "501".into(), stat: "S".into() });
        let unknown = ("4".to_string(), Ps::CouldNotAsk("timed out".into()));
        assert_eq!(survivors(&[gone.clone(), dead, alive.clone()]), Ok(vec!["3".to_string()]));
        assert!(survivors(&[gone.clone(), unknown.clone()]).is_err());
        assert!(survivors(&[alive, unknown]).is_err());
    }

    #[test]
    fn the_sandbox_answer_counts_renderers_and_the_gpu_process_only() {
        let kids = |list: &[(&str, i32)]| list.iter().map(|c| (c.0.to_string(), c.1)).collect::<Vec<_>>();
        assert_eq!(sandbox_answer(&kids(&[("renderer", 1), ("gpu-process", 1), ("utility", 0)])), Ok(true));
        assert_eq!(sandbox_answer(&kids(&[("renderer", 1), ("gpu-process", 0)])), Ok(false));
        assert_eq!(sandbox_answer(&kids(&[("renderer", 0), ("gpu-process", 1)])), Ok(false));
        assert!(sandbox_answer(&kids(&[("gpu-process", 1)])).is_err(), "no renderer was seen");
        assert!(sandbox_answer(&kids(&[("renderer", 1)])).is_err(), "no GPU process was seen");
        assert!(browser_broke_off("the pipe closed before a reply to message 1"));
        assert!(browser_broke_off("write: Broken pipe (os error 32)"));
        assert!(!browser_broke_off("no reply to message 1 within 45s"), "a stalled machine is not the sandbox");
        assert!(!browser_broke_off("poll: Interrupted system call (os error 4)"));
        assert!(sandbox_answer(&kids(&[("renderer", -1)])).is_err(), "the call failed");
        assert!(sandbox_answer(&kids(&[("renderer", 1), ("gpu-process", -1)])).is_err());
    }

    fn procargs(argc: i32, tail: &[u8]) -> Vec<u8> {
        let mut b = argc.to_ne_bytes().to_vec();
        b.extend_from_slice(tail);
        b
    }

    #[test]
    fn procargs2_gives_the_arguments_and_not_the_environment() {
        let b = procargs(3, b"/bin/x\0\0\0\0x\0--dir=/a b\0\xff\0HOME=/h\0");
        assert_eq!(parse_procargs2(&b).unwrap(), [b"x".to_vec(), b"--dir=/a b".to_vec(), b"\xff".to_vec()]);
        let empty_middle = procargs(3, b"/bin/x\0x\0\0z\0E=1\0");
        assert_eq!(parse_procargs2(&empty_middle).unwrap(), [b"x".to_vec(), Vec::new(), b"z".to_vec()]);
    }

    #[test]
    fn procargs2_refuses_a_short_buffer() {
        assert_eq!(parse_procargs2(b""), None);
        assert_eq!(parse_procargs2(&procargs(2, b"/bin/x\0x\0cut")), None);
        assert_eq!(parse_procargs2(&procargs(2, b"/bin/x")), None);
        assert_eq!(parse_procargs2(&procargs(-1, b"/bin/x\0x\0")), None);
        assert_eq!(parse_procargs2(&procargs(i32::MAX, b"/bin/x\0x\0")), None);
    }
}
