use super::{
    MailboxScanOutcome, ScopeRow, SearchAllMailboxesData, SearchScope, ToolIssue, finish_search,
    search_scope,
};
use crate::errors::AppError;

#[test]
fn cross_scope_schema() {
    let schema = schemars::schema_for!(crate::models::SearchAllMailboxesInput);
    let json = serde_json::to_value(schema).unwrap();
    for field in ["include_mailboxes", "exclude_mailboxes"] {
        let text = json["properties"][field]["description"].as_str().unwrap();
        assert!(text.contains("aliases") && text.contains("issues"));
    }
}

fn row<'a>(name: &'a str, delimiter: Option<&'a str>, selectable: bool) -> ScopeRow<'a> {
    ScopeRow {
        name,
        delimiter,
        selectable,
    }
}

fn scope(names: &[&str], inc: &[&str], exc: &[&str]) -> SearchScope {
    let rows: Vec<_> = names
        .iter()
        .map(|name| row(name, Some("/"), true))
        .collect();
    let owned = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
    search_scope(&rows, &owned(inc), &owned(exc))
}

fn finish(s: SearchScope, workers: Vec<MailboxScanOutcome>) -> SearchAllMailboxesData {
    finish_search("default".into(), 50, s.targets.len(), s.issues, workers)
}

fn success() -> MailboxScanOutcome {
    MailboxScanOutcome {
        searched: 1,
        ..Default::default()
    }
}

#[test]
fn cross_scope_providers() {
    let names = [
        "INBOX",
        "Sent Messages",
        "Sent Messages/2025",
        "Deleted Messages",
        "Deleted Messages/Old",
    ];
    let sent = &names[1..3];
    assert_eq!(
        scope(&names, &["Sent", "Sent Messages", "Sent"], &[]).targets,
        sent
    );
    assert_eq!(scope(&names, &[], &["Trash"]).targets, &names[..3]);
    let gmail = ["[Gmail]/Sent Mail", "[Gmail]/Trash"];
    for (i, alias) in ["Sent", "Trash"].iter().enumerate() {
        assert_eq!(scope(&gmail, &[*alias], &[]).targets, [gmail[i]]);
        assert_eq!(scope(&gmail, &[], &[*alias]).targets, [gmail[1 - i]]);
    }
    assert_eq!(
        scope(&["Sent Items", "Sent Messages"], &["Sent"], &[]).targets,
        ["Sent Items"]
    );
    assert_eq!(
        scope(&["SENT", "Sent", "Sent/X", "Sent Messages"], &["Sent"], &[]).targets,
        ["Sent", "Sent/X"]
    );
    assert_eq!(scope(&["SENT", "Sent"], &["sent"], &[]).targets, ["SENT"]);
    assert_eq!(
        scope(&["Sent/Old", "Sent Messages"], &["Sent"], &[]).targets,
        ["Sent/Old"]
    );
    let nested = scope(&names, &["Sent/2025"], &[]);
    assert!(nested.targets.is_empty() && nested.issues.len() == 1);
}

#[test]
fn cross_scope_boundaries() {
    let omitted: crate::models::SearchAllMailboxesInput =
        serde_json::from_value(serde_json::json!({"query":"sample"})).unwrap();
    let all = search_scope(
        &[row("INBOX", None, true)],
        &omitted.include_mailboxes.unwrap_or_default(),
        &omitted.exclude_mailboxes.unwrap_or_default(),
    );
    assert_eq!(all.targets, ["INBOX"]);
    assert!(all.issues.is_empty());
    assert_eq!(scope(&["INBOX"], &[], &[]).targets, all.targets);
    let rows = [
        row("Sent", Some("/"), false),
        row("Sent Messages", Some("/"), true),
        row("Sent/Old", Some("/"), true),
    ];
    let sent = [String::from("Sent")];
    assert_eq!(search_scope(&rows, &sent, &[]).targets, ["Sent/Old"]);
    let blocked = search_scope(&rows[..2], &[], &sent);
    assert_eq!(blocked.targets, ["Sent Messages"]);
    assert_eq!(blocked.issues[0].stage, "exclude_mailboxes[0]");
    for d in [Some("."), None] {
        let projects = [row("Projects.Old", d, true), row("Projects2", d, true)];
        let s = search_scope(&projects, &["Projects".into()], &[]);
        assert_eq!(
            s.targets,
            if d.is_some() {
                vec!["Projects.Old"]
            } else {
                vec![]
            }
        );
        assert_eq!(s.issues.len(), usize::from(d.is_none()));
    }
    let outside = scope(&["INBOX", "Deleted Messages"], &["INBOX"], &["Trash"]);
    assert!(outside.issues.is_empty());
    assert_eq!(outside.targets, ["INBOX"]);
}

#[test]
fn cross_scope_empty_and_missing() {
    let names = ["Sent Messages"];
    let empty = finish(scope(&names, &["Sent", "Sent Messages"], &names), vec![]);
    assert_eq!((empty.status.as_str(), empty.mailboxes_in_scope), ("ok", 0));
    assert!(empty.issues.is_empty());
    let clean = finish(scope(&names, &["Sent"], &[]), vec![success()]);
    assert_eq!((clean.status.as_str(), clean.total), ("ok", 0));
    let mixed = finish(scope(&names, &["Sent", "Absent"], &names), vec![]);
    assert_eq!(
        (mixed.status.as_str(), mixed.mailboxes_in_scope),
        ("failed", 0)
    );
    let misses = ["Absent", "Absent"];
    assert!(scope(&names, &misses, &[]).targets.is_empty());
    let failed = finish(scope(&names, &misses, &misses), vec![]);
    assert_eq!(
        (failed.status.as_str(), failed.mailboxes_in_scope),
        ("failed", 0)
    );
    assert_eq!(
        failed
            .issues
            .iter()
            .map(|i| i.stage.as_str())
            .collect::<Vec<_>>(),
        [
            "include_mailboxes[0]",
            "include_mailboxes[1]",
            "exclude_mailboxes[0]",
            "exclude_mailboxes[1]"
        ]
    );
    assert!(
        failed
            .issues
            .iter()
            .all(|i| i.code == "not_found" && !i.retryable && !i.message.contains("Absent"))
    );
    for s in [
        scope(&names, &[], &misses),
        scope(&names, &["Sent", "Absent"], &[]),
    ] {
        assert_eq!(s.targets, names);
        let r = finish(s, vec![success()]);
        assert_eq!(
            (r.status.as_str(), r.mailboxes_searched, r.total),
            ("partial", 1, 0)
        );
        assert!(r.mailboxes_failed.is_empty());
    }
}

#[test]
fn cross_scope_worker_issues() {
    let issue = |stage: &str| ToolIssue::from_error(stage, &AppError::Timeout("timeout".into()));
    let bad = || MailboxScanOutcome {
        failed: vec!["INBOX".into()],
        issues: vec![issue("examine INBOX")],
        ..Default::default()
    };
    let failed = finish(scope(&["INBOX"], &[], &["Absent"]), vec![bad()]);
    assert_eq!(failed.status, "failed");
    assert_eq!(failed.mailboxes_failed, ["INBOX"]);
    assert_eq!(failed.issues.len(), 2);
    let fetched = MailboxScanOutcome {
        total: 1,
        issues: vec![issue("summary")],
        ..success()
    };
    let s = scope(&["INBOX", "A", "B"], &[], &["Absent"]);
    let r = finish(s, vec![success(), fetched, bad()]);
    assert_eq!(
        (r.status.as_str(), r.mailboxes_searched, r.total),
        ("partial", 2, 1)
    );
    assert_eq!(
        r.issues
            .iter()
            .map(|i| i.stage.as_str())
            .collect::<Vec<_>>(),
        ["exclude_mailboxes[0]", "summary", "examine INBOX"]
    );
    assert_eq!(r.mailboxes_failed, ["INBOX"]);
}
