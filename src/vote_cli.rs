//! `zipherd vote`: the coinholder polls in a terminal, over the running
//! daemon's RPC. Lists the polls, shows a ballot in words, asks, casts it and
//! follows it until it is on the vote chain.

use crate::config::Config;
use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use std::io::{IsTerminal, Write};
use zeroize::Zeroizing;

/// How long the wallet stays unlocked for a vote whose passphrase was asked.
/// The run keeps its own copy, so this only covers starting it.
const UNLOCK_SECS: u32 = 120;

/// `1,17=accept others=reject` as the choices of `zipherd_vote`.
fn choices(args: &[String]) -> Result<Value> {
    let mut out = Map::new();
    for a in args {
        let (ids, option) = a.split_once('=').with_context(|| format!("{a:?}: write a choice as 1,17=accept"))?;
        let option = option.trim();
        let option = option.parse::<u32>().map(Value::from).unwrap_or_else(|_| json!(option));
        for id in ids.split(',').map(str::trim) {
            if id != "others" && id.parse::<u32>().is_err() {
                bail!("{id:?} is not a proposal number (or \"others\")");
            }
            if out.insert(id.to_string(), option.clone()).is_some() {
                bail!("proposal {id} is chosen twice");
            }
        }
    }
    Ok(Value::Object(out))
}

/// The one open poll `name` means: its position in the list, the start of its
/// id, or a part of its title.
fn find<'a>(polls: &'a [Value], name: &str) -> Result<&'a Value> {
    if let Some(p) = name.parse::<usize>().ok().and_then(|n| n.checked_sub(1)).and_then(|i| polls.get(i)) {
        return Ok(p);
    }
    let n = name.to_lowercase();
    let has = |p: &&Value| {
        p["round_id"].as_str().is_some_and(|r| n.len() >= 6 && r.starts_with(&n))
            || p["title"].as_str().is_some_and(|t| t.to_lowercase().contains(&n))
    };
    match polls.iter().filter(has).collect::<Vec<_>>()[..] {
        [p] => Ok(p),
        [] => bail!("no open poll is called {name:?}; `zipherd vote` lists them"),
        _ => bail!("several open polls match {name:?}; use the number `zipherd vote` lists"),
    }
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

/// Titles come from the poll's author: no control characters on a terminal.
fn clean(v: &Value) -> String {
    text(v).chars().filter(|c| !c.is_control()).collect()
}

fn ends(v: &Value) -> String {
    let Some(t) = v.as_u64() else { return String::new() };
    // Days since 1970 to a date (Howard Hinnant's civil_from_days).
    let z = t / 86_400 + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!("{y}-{m:02}-{d:02} {:02}:{:02} UTC", t / 3_600 % 24, t / 60 % 60)
}

fn power(w: &Value) -> String {
    match (w["voting_power"].as_str(), w["error"].as_str().or(w["reason"].as_str())) {
        (Some(p), None) => format!("{p} ZEC"),
        (_, Some(e)) => format!("none ({e})"),
        _ => "unknown".into(),
    }
}

async fn call(config: &Config, method: &str, params: Value) -> Result<Value> {
    crate::rpc_call(config, method, params).await
}

/// Unlock a locked wallet with the passphrase typed here. Returns whether it
/// was locked (and is to be locked again).
async fn unlock(config: &Config) -> Result<bool> {
    let info = call(config, "getwalletinfo", json!([])).await?;
    if info["unlocked_until"].as_u64().unwrap_or(0) > 0 {
        return Ok(false);
    }
    if !std::io::stdin().is_terminal() {
        bail!("the wallet is locked: unlock it with walletpassphrase first");
    }
    let p = Zeroizing::new(rpassword::prompt_password("Wallet passphrase: ")?);
    call(config, "walletpassphrase", json!([p.as_str(), UNLOCK_SECS])).await?;
    Ok(true)
}

pub async fn run(config: &Config, poll: Option<String>, args: Vec<String>, yes: bool) -> Result<()> {
    let listed = call(config, "zipherd_listpolls", json!([])).await?;
    let polls = listed["polls"].as_array().cloned().unwrap_or_default();
    let Some(name) = poll else {
        if polls.is_empty() {
            println!("No poll is open.");
        }
        for (i, p) in polls.iter().enumerate() {
            println!("{}. {}", i + 1, clean(&p["title"]));
            println!("   ends {}   your voting power: {}", ends(&p["ends"]), power(&p["weight"]));
            if !voted(p).is_empty() {
                println!("   {}", voted(p));
            }
        }
        if !polls.is_empty() {
            println!("\nSee one:  zipherd vote 1\nVote:     zipherd vote 1 1,17=accept");
        }
        return Ok(());
    };
    let p = find(&polls, &name)?;
    if args.is_empty() {
        println!("{}\nends {}   your voting power: {}", clean(&p["title"]), ends(&p["ends"]), power(&p["weight"]));
        println!("{}{}", voted(p), if voted(p).is_empty() { "" } else { "\n" });
        let mut last = Value::Null;
        for q in p["proposals"].as_array().into_iter().flatten() {
            println!("{:>3}  {}", q["id"].to_string(), clean(&q["title"]));
            // The options are mostly the same: shown when they change.
            if q["options"] != last {
                for o in q["options"].as_array().into_iter().flatten() {
                    println!("       {} = {}", o["index"], clean(&o["label"]));
                }
                last = q["options"].clone();
            }
        }
        println!(
            "\nVote:  zipherd vote {name:?} 1,17=accept\nProposals you do not name are skipped (others=reject answers \
             them all). You see the whole ballot and confirm it before it is cast; a vote is final."
        );
        return Ok(());
    }
    let (round, mut choices) = (p["round_id"].clone(), choices(&args)?);
    skip_unnamed(&mut choices, yes);
    let plan = call(config, "zipherd_vote", json!([round, choices, true])).await?;
    println!("{}\nyour voting power: {}\n", clean(&plan["title"]), power(&plan["weight"]));
    for b in plan["ballot"].as_array().into_iter().flatten() {
        println!("{:>3}  {}\n       {}", b["id"].to_string(), clean(&b["title"]), clean(&b["vote"]));
    }
    if !yes {
        if !std::io::stdin().is_terminal() {
            bail!(
                "nothing was cast: add --yes to cast without being asked (every proposal then needs an answer, e.g. \
                 others=skip)"
            );
        }
        println!("\n{}", count(&plan["ballot"]));
        print!("A vote is final. Cast this ballot? [y/N] ");
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        if !matches!(line.trim().to_lowercase().as_str(), "y" | "yes") {
            println!("Nothing was cast.");
            return Ok(());
        }
    }
    let locked = unlock(config).await?;
    // The ballot as it was shown, not the words again.
    let cast = tokio::select! {
        cast = call(config, "zipherd_vote", json!([round, as_shown(&plan["ballot"])?])) => cast,
        _ = tokio::signal::ctrl_c() => Err(anyhow::anyhow!(
            "stopped before the vote was known to have started: see zipherd_votestatus"
        )),
    };
    if locked && let Err(e) = call(config, "walletlock", json!([])).await {
        eprintln!("The wallet could not be locked again ({e:#}); it locks by itself in {UNLOCK_SECS} seconds.");
    }
    cast?;
    let mut stage = String::new();
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let s = call(config, "zipherd_votestatus", json!([round])).await?;
        let r = &s[0]["report"];
        if r["voted"] == json!(true) {
            println!("\nVoted, in {} seconds.", r["cast_secs"]);
            if s[0]["running"] == json!(true) {
                println!(
                    "Keep zipherd running: it makes sure the encrypted shares of your vote arrive ({} left; follow with \
                     zipherd_votestatus).",
                    r["shares_total"].as_u64().unwrap_or(0).saturating_sub(r["shares_confirmed"].as_u64().unwrap_or(0))
                );
            }
            return Ok(());
        }
        if s[0]["running"] != json!(true) {
            match r["message"].as_str() {
                Some(m) => bail!("not cast: {m}"),
                None => bail!("not cast: {r}"),
            }
        }
        let now = match text(&r["stage"]).split([' ', '{']).next().unwrap_or_default() {
            "delegating" | "Delegate" => "Proving your voting power",
            "CastVote" => "Casting your votes",
            other => other,
        }
        .to_string();
        if now != stage && !now.is_empty() {
            println!("{now} …");
            stage = now;
        }
    }
}

/// The choices of a ballot that was shown, by number.
fn as_shown(ballot: &Value) -> Result<Value> {
    let row = |b: &Value| Some((b["id"].as_u64()?.to_string(), b.get("choice")?.clone()));
    let rows = ballot.as_array().context("zipherd showed no ballot")?;
    rows.iter().map(row).collect::<Option<Map<_, _>>>().map(Value::Object).context("zipherd is older than this command")
}

/// How much of a ballot is answered, for the question before it is cast.
fn count(ballot: &Value) -> String {
    let all = ballot.as_array().map_or(0, Vec::len);
    let skipped = ballot.as_array().into_iter().flatten().filter(|b| b["skipped"] == json!(true)).count();
    format!("{} of {all} proposals answered, {skipped} skipped.", all - skipped)
}

/// A proposal not named is skipped: the ballot is shown before it is cast.
/// With `--yes` nobody looks at it, so a missing answer stays an error.
fn skip_unnamed(choices: &mut Value, yes: bool) {
    if let Some(c) = choices.as_object_mut().filter(|c| !yes && !c.contains_key("others")) {
        c.insert("others".into(), json!("skip"));
    }
}

/// What to say about a vote these coins already cast (nothing if none).
fn voted(p: &Value) -> &'static str {
    match (text(&p["voted"]), p["voted_here"] == json!(true)) {
        ("yes", true) => "voted, from this wallet",
        ("yes", false) => "already voted with these coins, from another app or an earlier setup",
        ("partly", _) => "part of these coins already voted",
        ("unknown", _) if p["weight"]["eligible"] == json!(true) => "could not check whether these coins voted already",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(args: &[&str]) -> Result<Value> {
        choices(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn choices_are_read_from_words() {
        assert_eq!(of(&["1,17=accept", "others=1"]).unwrap(), json!({"1": "accept", "17": "accept", "others": 1}));
        assert_eq!(of(&["2=reject - do not"]).unwrap(), json!({"2": "reject - do not"}));
        for bad in [&["1"][..], &["x=accept"], &["1=accept", "1=reject"], &["1,,2=accept"]] {
            assert!(of(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_poll_is_found_by_number_id_or_title() {
        let polls = [
            json!({"round_id": "079e6243aa", "title": "Grants, Part 2 of 2"}),
            json!({"round_id": "42e8b475bb", "title": "Grants, Part 1 of 2"}),
        ];
        for (name, i) in [("1", 0), ("2", 1), ("42e8b4", 1), ("part 2 of", 0)] {
            assert_eq!(find(&polls, name).unwrap(), &polls[i], "{name}");
        }
        assert!(find(&polls, "grants").is_err() && find(&polls, "3").is_err() && find(&polls, "42").is_err());
    }

    #[test]
    fn what_was_shown_is_what_is_cast() {
        let ballot = json!([{ "id": 1, "vote": "Accept", "choice": 0 }, { "id": 17, "choice": "skip" }]);
        assert_eq!(as_shown(&ballot).unwrap(), json!({"1": 0, "17": "skip"}));
        assert!(as_shown(&json!([{ "id": 1, "vote": "Accept" }])).is_err() && as_shown(&Value::Null).is_err());
    }

    #[test]
    fn the_skipped_proposals_are_counted() {
        let ballot = json!([{ "skipped": false }, { "skipped": true }, { "skipped": true }]);
        assert_eq!(count(&ballot), "1 of 3 proposals answered, 2 skipped.");
    }

    #[test]
    fn proposals_not_named_are_skipped_when_someone_confirms() {
        let with = |args: &[&str], yes: bool| {
            let mut c = of(args).unwrap();
            skip_unnamed(&mut c, yes);
            c
        };
        assert_eq!(with(&["17=accept"], false), json!({ "17": "accept", "others": "skip" }));
        assert_eq!(with(&["17=accept", "others=1"], false), json!({ "17": "accept", "others": 1 }));
        assert_eq!(with(&["17=accept"], true), json!({ "17": "accept" }));
    }

    #[test]
    fn a_vote_cast_elsewhere_is_said() {
        let p = |v: &str, here: bool| voted(&json!({ "voted": v, "voted_here": here, "weight": { "eligible": true } }));
        assert_eq!(p("yes", true), "voted, from this wallet");
        assert!(p("yes", false).starts_with("already voted"));
        assert!(p("partly", false).starts_with("part of"));
        assert!(p("unknown", false).starts_with("could not check"));
        assert_eq!(p("no", false), "");
        assert_eq!(voted(&json!({ "voted": "unknown", "weight": { "eligible": false } })), "");
    }

    #[test]
    fn the_end_of_a_poll_is_a_date() {
        assert_eq!(ends(&json!(1_798_574_400)), "2026-12-29 20:00 UTC");
        assert_eq!(ends(&json!(951_782_400)), "2000-02-29 00:00 UTC");
        assert_eq!(ends(&Value::Null), "");
    }

    #[test]
    fn a_title_cannot_move_the_cursor() {
        assert_eq!(clean(&json!("a\u{1b}[2Jb\nc")), "a[2Jbc");
    }
}
