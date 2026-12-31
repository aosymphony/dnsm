//! `aoex dnsm` — DNS MANAGEMENT (family dnsm): the estate's zones and
//! records at their DNS providers, kept as desired state.
//!
//! - `list zones | records | providers | audit` — what the providers hold,
//!   which kinds dnsm speaks, what it changed.
//! - `show record` — one name's records.
//! - `plan zone` — the desired-state file against the provider: the changes
//!   and their digest.
//! - `apply zone` — makes them (dry run by default; four eyes for a
//!   production zone; every change an audit line).
//! - `create record`, `delete record`, `set ttl` — one change, the same rules.
//! - `check record | zone` — what the zone's authoritative servers answer,
//!   waited for until they all answer it; `check dnssec` — the zone's keys,
//!   signatures and its parent's DS; `check drift` — every zone planned,
//!   drift told through the notifier.
//! - `import zone` — the desired-state file written from the provider or a
//!   zone file; `export zone` — a zone as YAML or as a zone file.
//!
//! Exit: 0 · 1 a check that does not match, a change that failed, drift · 2 usage ·
//! 3 refused (the configuration, a file, the provider, four eyes, the zone's right, a conflict).

mod ops;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

/// The family's message catalog (DNSM<NNNN><severity>).
pub(crate) const MESSAGES: &str = include_str!("../../specs/msgs/messages.yaml");

/// DNS management: the estate's zones and records at their DNS providers
/// (ClouDNS, any RFC 2136 server — BIND, Knot, PowerDNS, Windows DNS), kept
/// as desired state. A zone's records are written down in a file; plan says
/// how the provider differs, apply makes it so — a dry run unless asked,
/// four eyes for a production zone, every change a line of the hash-chained
/// audit; check asks the zone's authoritative servers and waits until they
/// all answer it
#[derive(Parser)]
#[command(name = "aoex-dnsm", bin_name = "aoex dnsm", version, disable_help_subcommand = true)]
pub(crate) struct Cli {
    #[command(subcommand)]
    command: Top,
}

#[derive(Subcommand)]
enum Top {
    /// List: zones, records — what the providers hold; providers — the kinds dnsm speaks and the configured ones; audit — every change dnsm made.
    List {
        #[command(subcommand)]
        cmd: ListCmd,
    },
    /// Show: record — one name's records at the provider.
    Show {
        #[command(subcommand)]
        cmd: ShowCmd,
    },
    /// Plan: zone — the desired-state file against the provider: the changes and their digest.
    Plan {
        #[command(subcommand)]
        cmd: PlanCmd,
    },
    /// Apply: zone — make the provider hold what the desired-state file says (a dry run unless --dry-run false).
    Apply {
        #[command(subcommand)]
        cmd: ApplyCmd,
    },
    /// Create: record — one record added at the provider (a dry run unless --dry-run false).
    Create {
        #[command(subcommand)]
        cmd: CreateCmd,
    },
    /// Delete: record — a record removed at the provider (a dry run unless --dry-run false).
    Delete {
        #[command(subcommand)]
        cmd: DeleteCmd,
    },
    /// Set: ttl — a record set's time to live changed at the provider (a dry run unless --dry-run false).
    Set {
        #[command(subcommand)]
        cmd: SetCmd,
    },
    /// Check: record, zone — what the zone's authoritative servers answer, waited for; dnssec — its keys and its parent's DS; drift — every zone planned against its providers.
    Check {
        #[command(subcommand)]
        cmd: CheckCmd,
    },
    /// Import: zone — the zone's desired-state file written from what the provider holds or from a zone file.
    Import {
        #[command(subcommand)]
        cmd: ImportCmd,
    },
    /// Export: zone — a zone's records as a desired-state file (YAML) or a zone file (BIND).
    Export {
        #[command(subcommand)]
        cmd: ExportCmd,
    },
    /// Write the man pages (`aoex-dnsm.1`, `aoex-dnsm-<verb>.1`).
    #[command(hide = true)]
    GenMan {
        #[arg(long, default_value = "cli/man")]
        out: PathBuf,
    },
    /// Dump the CLI surface spec (`specs/run/cli/cli.yaml`).
    #[command(hide = true, name = "gen-specs-cli")]
    GenSpecsCli {
        #[arg(long, default_value = "specs/run/cli/cli.yaml")]
        out: PathBuf,
    },
}

/// The format of what a command writes on stdout.
#[derive(Clone, Copy, ValueEnum, PartialEq, Eq, Debug)]
pub(crate) enum Output {
    Text,
    Json,
    Yaml,
}

/// Where an import reads from.
#[derive(Clone, Copy, ValueEnum, PartialEq, Eq, Debug)]
pub(crate) enum ImportFrom {
    Provider,
    File,
    Kubernetes,
}

/// Where an export reads from.
#[derive(Clone, Copy, ValueEnum, PartialEq, Eq, Debug)]
pub(crate) enum ExportFrom {
    Provider,
    Desired,
}

/// The format of an export.
#[derive(Clone, Copy, ValueEnum, PartialEq, Eq, Debug)]
pub(crate) enum ExportFormat {
    Yaml,
    Bind,
}

/// The dry-run switch of a write: true unless the caller says false.
fn dry_run_help() -> &'static str {
    "true (the default) = plan and say what would change, change nothing; false = make the change"
}

#[derive(Subcommand)]
enum ListCmd {
    /// The record sets of a routing policy at a zone's provider: which of several answers a client gets, by weight, failover, latency or place, with the health check (Route 53).
    ///
    /// Read only. SHARE is the part of the clients a weighted set answers.
    /// Exit 0; 3 the provider is not read for policies.
    #[command(after_long_help = "Examples:\n  aoex dnsm list steering --zone example.net\n  aoex dnsm list steering --zone example.net --name www --output json")]
    Steering {
        /// The zone (aomation.net).
        #[arg(long, value_name = "ZONE", required = true)]
        zone: String,
        /// Only this name; empty = every one.
        #[arg(long, value_name = "NAME", default_value = "")]
        name: String,
        /// The provider; empty = the zone's.
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// The zones the providers hold and the zones the configuration names: name, provider, kind, production, a desired-state file.
    ///
    /// Every configured provider is asked for the zones its login reaches
    /// (ClouDNS: the zones delegated to the sub-user; an RFC 2136 server
    /// lists none — its zones are those dnsm.yaml gives it). A provider not
    /// answering is said on stderr and its configured zones still listed.
    /// Exit 0; 3 the configuration does not hold.
    #[command(after_long_help = "Examples:\n  aoex dnsm list zones\n  aoex dnsm list zones --provider cloudns --output json")]
    Zones {
        /// Only this provider (its name in dnsm.yaml); empty = every provider.
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// A zone's records at its provider: name, ttl, type, value — the types dnsm manages (A, AAAA, CNAME, TXT, MX, CAA, SRV, NS, PTR, HTTPS, SVCB, TLSA, SSHFP, NAPTR, DS, ALIAS).
    ///
    /// Read only. Each record says whether the zone's desired-state file
    /// names its set (`managed`), and the provider's id where it has one.
    /// Exit 0; 3 the zone, the configuration or the provider does not hold.
    #[command(
        after_long_help = "Examples:\n  aoex dnsm list records --zone aomation.net\n  aoex dnsm list records --zone aomation.net --type CNAME\n  aoex dnsm list records --zone aomation.net --name wiki --output json"
    )]
    Records {
        /// The zone (aomation.net).
        #[arg(long, value_name = "ZONE", required = true)]
        zone: String,
        /// Only records of this type (A, AAAA, CNAME, TXT, MX, CAA, SRV, NS, PTR, HTTPS, SVCB, TLSA, SSHFP, NAPTR, DS, ALIAS); empty = every type.
        #[arg(long = "type", value_name = "TYPE", default_value = "")]
        rtype: String,
        /// Only records of this name (relative to the zone, @ the zone itself, or the full name); empty = every name.
        #[arg(long, value_name = "NAME", default_value = "")]
        name: String,
        /// The provider; empty = the zone's (its file, dnsm.yaml).
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// The provider kinds dnsm knows (cloudns live; rfc2136, powerdns, infoblox, route53, azure, google and cloudflare built) and the providers dnsm.yaml configures.
    ///
    /// No provider is spoken to and no secret read: the kinds with their
    /// state and keys, each configured provider with its kind and the
    /// references it names. Exit 0; 3 the configuration does not hold.
    #[command(after_long_help = "Examples:\n  aoex dnsm list providers\n  aoex dnsm list providers --output json")]
    Providers {
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// Every change dnsm made at a provider, newest first: when, who, zone, change, digest, approval, outcome — and whether the audit's chain is whole.
    ///
    /// The audit is `$AO_DATA/dnsm/audit.jsonl`, one hash-chained line per
    /// change. Exit 0; 3 the chain is broken (the line is named).
    #[command(after_long_help = "Examples:\n  aoex dnsm list audit\n  aoex dnsm list audit --zone aomation.net --limit 20 --output json")]
    Audit {
        /// Only the changes of this zone; empty = every zone.
        #[arg(long, value_name = "ZONE", default_value = "")]
        zone: String,
        /// At most this many lines, newest first; 0 = every one.
        #[arg(long, value_name = "LIMIT", default_value_t = 50)]
        limit: u64,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
}

#[derive(Subcommand)]
enum ShowCmd {
    /// One name's records at the provider (every type, or one), and what the desired-state file says of them.
    ///
    /// Exit 0; 3 the zone or the provider does not hold, or the name holds
    /// no record (DNSM1020E).
    #[command(after_long_help = "Examples:\n  aoex dnsm show record --zone aomation.net --name wiki\n  aoex dnsm show record --zone aomation.net --name @ --type MX --output json")]
    Record {
        /// The zone (aomation.net).
        #[arg(long, value_name = "ZONE", required = true)]
        zone: String,
        /// The name (relative to the zone, @ the zone itself, or the full name).
        #[arg(long, value_name = "NAME", required = true)]
        name: String,
        /// Only this type; empty = every type.
        #[arg(long = "type", value_name = "TYPE", default_value = "")]
        rtype: String,
        /// The provider; empty = the zone's.
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// Whether the provider signs the zone (DNSSEC), in its own word, and the DS records it names for the parent. Read only.
    ///
    /// What the name servers answer and what the parent holds is `check
    /// dnssec`. Exit 0; 3 the provider does not switch signing through its
    /// interface, or the configuration does not hold.
    #[command(after_long_help = "Examples:\n  aoex dnsm show signing --zone lab.example.net\n  aoex dnsm show signing --zone lab.example.net --output json")]
    Signing {
        /// The zone (aomation.net).
        #[arg(long, value_name = "ZONE", required = true)]
        zone: String,
        /// The provider; empty = the zone's.
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
}

#[derive(Subcommand)]
enum PlanCmd {
    /// The zone's desired-state file against what its provider holds: every change apply would make, in its order, and their digest.
    ///
    /// A managed set (one name, one type the file names) is made exactly
    /// the file's: values added, removed, their ttl set. Sets the file does
    /// not name are left (removed with `prune: true`, never a kept name nor
    /// the zone's NS). A CNAME beside other records is a conflict: apply
    /// refuses it. The digest names exactly these changes — the four-eyes
    /// approval of a production zone is for it. Read only. Exit 0; 3 the
    /// file, the configuration or the provider does not hold.
    #[command(after_long_help = "Examples:\n  aoex dnsm plan zone --zone aomation.net\n  aoex dnsm plan zone --file zones/lab.example.net.yaml --output json")]
    Zone {
        /// The zone; its file is `$AO_HOME/config/dnsm/zones/<zone>.yaml`. Empty = the zone the file names.
        #[arg(long, value_name = "ZONE", default_value = "")]
        zone: String,
        /// A desired-state file instead of the zone's in the store; empty = the store's.
        #[arg(value_hint = clap::ValueHint::AnyPath, long, value_name = "FILE", default_value = "")]
        file: String,
        /// The provider; empty = the zone's.
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
}

#[derive(Subcommand)]
enum ApplyCmd {
    /// Make the provider hold what the zone's desired-state file says: the plan's changes one by one, each an audit line — a dry run unless --dry-run false.
    ///
    /// The dry run (the default) prints the plan and its digest. With
    /// --dry-run false: a conflict refuses the plan (nothing made); a
    /// production zone (the default: `production: false` says otherwise)
    /// needs a second person's approval of exactly this digest —
    /// `aoex usrm authorize --family dnsm --verb apply-zone --param
    /// changes=<digest> --four-eyes true` — asked with `aoex usrm request
    /// approval --for "aoex dnsm apply-zone --changes <digest>"` and given with --changes-approval (`--approval` is the router's own flag, checked against the whole command line). A change that fails stops the
    /// apply there (the made ones stay, each in the audit). Afterwards the
    /// zone is planned again: what is still different is said. Exit 0; 1 a
    /// change failed; 3 refused.
    #[command(
        after_long_help = "Examples:\n  aoex dnsm apply zone --zone aomation.net\n  aoex dnsm apply zone --zone aomation.net --dry-run false --changes-approval ap-4f2a9c\n  aoex dnsm apply zone --zone lab.example.net --dry-run false"
    )]
    Zone {
        /// The zone; empty = the zone the file names.
        #[arg(long, value_name = "ZONE", default_value = "")]
        zone: String,
        /// A desired-state file instead of the zone's in the store; empty = the store's.
        #[arg(value_hint = clap::ValueHint::AnyPath, long, value_name = "FILE", default_value = "")]
        file: String,
        /// The provider; empty = the zone's.
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = true, help = dry_run_help())]
        dry_run: bool,
        /// The id of the approval another account granted for exactly this plan's changes (their digest; a production zone); empty = none.
        #[arg(long = "changes-approval", value_name = "CHANGES_APPROVAL", default_value = "")]
        approval: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
}

#[derive(Subcommand)]
enum CreateCmd {
    /// One record added beside what its name holds — a dry run unless --dry-run false; four eyes for a production zone.
    ///
    /// The value in its type's form: A 192.0.2.1, AAAA 2001:db8::1, CNAME
    /// host.example.net, TXT any text, MX `10 mail.example.net`, SRV
    /// `10 5 443 target.example.net`, CAA `0 issue "letsencrypt.org"`, NS,
    /// PTR a host. A CNAME beside other records is refused. A record the
    /// name holds already is no change. When the zone has a desired-state
    /// file the record is not written into it — the next apply would remove
    /// it again if the file manages the set (said). Exit 0; 1 the provider
    /// refused the change; 3 refused.
    #[command(
        after_long_help = "Examples:\n  aoex dnsm create record --zone aomation.net --name wiki --type CNAME --value ao01.aomation.net --ttl 300\n  aoex dnsm create record --zone lab.example.net --name www --type A --value 192.0.2.1 --dry-run false"
    )]
    Record {
        /// The zone (aomation.net).
        #[arg(long, value_name = "ZONE", required = true)]
        zone: String,
        /// The name (relative to the zone, @ the zone itself, or the full name).
        #[arg(long, value_name = "NAME", required = true)]
        name: String,
        /// The type: A, AAAA, CNAME, TXT, MX, CAA, SRV, NS, PTR, HTTPS, SVCB, TLSA, SSHFP, NAPTR, DS, ALIAS.
        #[arg(long = "type", value_name = "TYPE", required = true)]
        rtype: String,
        /// The value in its type's form.
        #[arg(long, value_name = "VALUE", required = true)]
        value: String,
        /// The time to live, seconds (ClouDNS takes 60, 300, 900, 1800, 3600, …).
        #[arg(long, value_name = "TTL", default_value_t = 3600)]
        ttl: u32,
        /// The provider; empty = the zone's.
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = true, help = dry_run_help())]
        dry_run: bool,
        /// The id of the approval another account granted for exactly this change (its digest; a production zone); empty = none.
        #[arg(long = "changes-approval", value_name = "CHANGES_APPROVAL", default_value = "")]
        approval: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
}

#[derive(Subcommand)]
enum DeleteCmd {
    /// A record removed — one value, or every value of the name and type — a dry run unless --dry-run false; four eyes for a production zone.
    ///
    /// Nothing there is no change. When the zone's desired-state file
    /// names the record the next apply adds it again (said). Exit 0; 1 the
    /// provider refused; 3 refused.
    #[command(
        after_long_help = "Examples:\n  aoex dnsm delete record --zone aomation.net --name old --type A\n  aoex dnsm delete record --zone aomation.net --name @ --type TXT --value 'v=spf1 -all' --dry-run false"
    )]
    Record {
        /// The zone (aomation.net).
        #[arg(long, value_name = "ZONE", required = true)]
        zone: String,
        /// The name (relative to the zone, @ the zone itself, or the full name).
        #[arg(long, value_name = "NAME", required = true)]
        name: String,
        /// The type: A, AAAA, CNAME, TXT, MX, CAA, SRV, NS, PTR, HTTPS, SVCB, TLSA, SSHFP, NAPTR, DS, ALIAS.
        #[arg(long = "type", value_name = "TYPE", required = true)]
        rtype: String,
        /// Only this value; empty = every value of the name and type.
        #[arg(long, value_name = "VALUE", default_value = "")]
        value: String,
        /// The provider; empty = the zone's.
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = true, help = dry_run_help())]
        dry_run: bool,
        /// The id of the approval another account granted for exactly this change (its digest; a production zone); empty = none.
        #[arg(long = "changes-approval", value_name = "CHANGES_APPROVAL", default_value = "")]
        approval: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
}

#[derive(Subcommand)]
enum SetCmd {
    /// The weight of one weighted record set: how many of the clients it answers, 0 = none — a dry run unless --dry-run false; four eyes for a production zone (Route 53).
    ///
    /// Everything else of the set stays as it is. Refused for the last set of
    /// a name with a weight: when all are 0, every one answers again. Exit 0;
    /// 1 the provider refused; 3 refused.
    #[command(
        after_long_help = "Examples:\n  aoex dnsm set weight --zone example.net --name www --type A --set-id fra1 --weight 0\n  aoex dnsm set weight --zone example.net --name www --type A --set-id fra1 --weight 50 --dry-run false"
    )]
    Weight {
        /// The zone (aomation.net).
        #[arg(long, value_name = "ZONE", required = true)]
        zone: String,
        /// The name (relative to the zone, @ the zone itself, or the full name).
        #[arg(long, value_name = "NAME", required = true)]
        name: String,
        /// The type: A, AAAA, CNAME, ….
        #[arg(long = "type", value_name = "TYPE", required = true)]
        rtype: String,
        /// Which of the sets of the name (list steering, SET).
        #[arg(long = "set-id", value_name = "SET_ID", required = true)]
        set_id: String,
        /// 0 to 255; the share is the weight in the sum of the name's weights.
        #[arg(long, value_name = "WEIGHT", required = true)]
        weight: u32,
        /// The provider; empty = the zone's.
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = true, help = dry_run_help())]
        dry_run: bool,
        /// The id of the approval another account granted for exactly this change (its digest; a production zone); empty = none.
        #[arg(long = "changes-approval", value_name = "CHANGES_APPROVAL", default_value = "")]
        approval: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// A record set's time to live (every value of one name and type) — a dry run unless --dry-run false; four eyes for a production zone.
    ///
    /// Exit 0; 1 the provider refused; 3 refused (no such set: DNSM1020E).
    #[command(
        after_long_help = "Examples:\n  aoex dnsm set ttl --zone aomation.net --name wiki --type CNAME --ttl 300\n  aoex dnsm set ttl --zone lab.example.net --name www --type A --ttl 60 --dry-run false"
    )]
    Ttl {
        /// The zone (aomation.net).
        #[arg(long, value_name = "ZONE", required = true)]
        zone: String,
        /// The name (relative to the zone, @ the zone itself, or the full name).
        #[arg(long, value_name = "NAME", required = true)]
        name: String,
        /// The type: A, AAAA, CNAME, TXT, MX, CAA, SRV, NS, PTR, HTTPS, SVCB, TLSA, SSHFP, NAPTR, DS, ALIAS.
        #[arg(long = "type", value_name = "TYPE", required = true)]
        rtype: String,
        /// The new time to live, seconds.
        #[arg(long, value_name = "TTL", required = true)]
        ttl: u32,
        /// The provider; empty = the zone's.
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = true, help = dry_run_help())]
        dry_run: bool,
        /// The id of the approval another account granted for exactly this change (its digest; a production zone); empty = none.
        #[arg(long = "changes-approval", value_name = "CHANGES_APPROVAL", default_value = "")]
        approval: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// The signing of a zone (DNSSEC) switched on or off at its provider, with keys the provider makes and keeps — a dry run unless --dry-run false; four eyes for a production zone.
    ///
    /// On: the zone is signed; the DS record is then to be put at the
    /// parent (`check dnssec` names it). Off: refused while the parent still
    /// holds a DS record, or when the parent could not be asked: every
    /// validating resolver would refuse the zone's answers. PowerDNS,
    /// Cloudflare, Google and Azure; the others say why not. Exit 0; 1 the
    /// provider refused; 3 refused.
    #[command(
        after_long_help = "Examples:\n  aoex dnsm set signing --zone lab.example.net --enabled true\n  aoex dnsm set signing --zone lab.example.net --enabled false --dry-run false"
    )]
    Signing {
        /// The zone (aomation.net).
        #[arg(long, value_name = "ZONE", required = true)]
        zone: String,
        /// true: the provider signs the zone; false: it stops signing it.
        #[arg(long, value_name = "ENABLED", action = clap::ArgAction::Set, required = true)]
        enabled: bool,
        /// The parent zone's servers asked for the DS record before the signing ends, host or host:port, with a comma between; empty = the parent zone's NS records.
        #[arg(long = "parent-nameservers", value_name = "PARENT_NAMESERVERS", default_value = "")]
        parent_nameservers: String,
        /// The provider; empty = the zone's.
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = true, help = dry_run_help())]
        dry_run: bool,
        /// The id of the approval another account granted for exactly this change (its digest; a production zone); empty = none.
        #[arg(long = "changes-approval", value_name = "CHANGES_APPROVAL", default_value = "")]
        approval: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
}

#[derive(Subcommand)]
enum CheckCmd {
    /// What each authoritative server of the zone answers for one name and type, against what should be there — waited for up to --wait-for seconds.
    ///
    /// Each server is asked directly (no recursion, no cache between). What
    /// should be there: --value when given, else the zone's desired-state
    /// file when it names the set, else what the provider holds. The
    /// servers: --nameservers, else the zone's NS records. Exit 0 every
    /// server answers it; 1 not after the wait; 3 refused.
    #[command(
        after_long_help = "Examples:\n  aoex dnsm check record --zone aomation.net --name wiki --type CNAME\n  aoex dnsm check record --zone aomation.net --name wiki --type CNAME --value ao01.aomation.net --wait-for 300\n  aoex dnsm check record --zone lab.example.net --name www --type A --nameservers 127.0.0.1:5353"
    )]
    Record {
        /// The zone (aomation.net).
        #[arg(long, value_name = "ZONE", required = true)]
        zone: String,
        /// The name (relative to the zone, @ the zone itself, or the full name).
        #[arg(long, value_name = "NAME", required = true)]
        name: String,
        /// The type: A, AAAA, CNAME, TXT, MX, CAA, SRV, NS, PTR, HTTPS, SVCB, TLSA, SSHFP, NAPTR, DS, ALIAS.
        #[arg(long = "type", value_name = "TYPE", required = true)]
        rtype: String,
        /// The one value expected; empty = the desired-state file's set, else the provider's.
        #[arg(long, value_name = "VALUE", default_value = "")]
        value: String,
        /// Wait up to this many seconds for every server to answer it; 0 = look once.
        #[arg(long = "wait-for", value_name = "WAIT_FOR", default_value_t = 0)]
        wait_for: u64,
        /// The servers to ask, comma-separated host or host:port; empty = the zone's NS records.
        #[arg(long, value_name = "NAMESERVERS", default_value = "")]
        nameservers: String,
        /// The provider (when what is expected is what it holds); empty = the zone's.
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// Every record set of the zone's desired-state file asked of every authoritative server — waited for up to --wait-for seconds.
    ///
    /// No provider is spoken to: the file says what should be there, the
    /// servers what is. Exit 0 all answer it; 1 not after the wait; 3 the
    /// zone has no file (DNSM1025E) or refused.
    #[command(after_long_help = "Examples:\n  aoex dnsm check zone --zone aomation.net\n  aoex dnsm check zone --zone lab.example.net --nameservers 127.0.0.1:5353 --wait-for 60 --output json")]
    Zone {
        /// The zone; empty = the zone the file names.
        #[arg(long, value_name = "ZONE", default_value = "")]
        zone: String,
        /// A desired-state file instead of the zone's in the store; empty = the store's.
        #[arg(value_hint = clap::ValueHint::AnyPath, long, value_name = "FILE", default_value = "")]
        file: String,
        /// Wait up to this many seconds for every server to answer every set; 0 = look once.
        #[arg(long = "wait-for", value_name = "WAIT_FOR", default_value_t = 0)]
        wait_for: u64,
        /// The servers to ask, comma-separated host or host:port; empty = the zone's NS records.
        #[arg(long, value_name = "NAMESERVERS", default_value = "")]
        nameservers: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// The zone's DNSSEC: its keys as every authoritative server answers them, whether each signs, the parent's DS — and whether the chain holds.
    ///
    /// Each server is asked the zone's DNSKEY and its SOA with the DO bit
    /// (the signatures come along); the parent's servers (--parent-nameservers,
    /// else the parent zone's NS records) its DS. The state: unsigned,
    /// unanchored (signed, the parent holds no DS: the DS to publish is
    /// said — `aoex dnsm create record --zone <parent> --name <label>
    /// --type DS --value …` where dnsm manages the parent), secure (a DS of
    /// the parent is the SHA-1/256/384 digest of a key-signing key), broken
    /// (the parent's DS name no key), inconsistent (servers differ, one
    /// does not sign). A read: nothing is changed. Exit 0 secure or
    /// unsigned; 1 unanchored, broken or inconsistent; 3 refused.
    #[command(after_long_help = "Examples:\n  aoex dnsm check dnssec --zone aomation.net\n  aoex dnsm check dnssec --zone signed.lab.example.net --nameservers 127.0.0.1:5353 --parent-nameservers 127.0.0.1:5353 --output json")]
    Dnssec {
        /// The zone (aomation.net).
        #[arg(long, value_name = "ZONE")]
        zone: String,
        /// The zone's servers to ask, comma-separated host or host:port; empty = the zone's NS records.
        #[arg(long, value_name = "NAMESERVERS", default_value = "")]
        nameservers: String,
        /// The parent zone's servers to ask for the DS, comma-separated host or host:port; empty = the parent's NS records.
        #[arg(long = "parent-nameservers", value_name = "PARENT_NAMESERVERS", default_value = "")]
        parent_nameservers: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// Every zone with a desired-state file planned against its provider: a zone whose provider differs has DRIFTED — told through the notifier (ntfr).
    ///
    /// The scheduled form of plan zone (a read: nothing is changed). For
    /// each zone (--zone one, else every file in the store) the plan is
    /// made; changes or conflicts are drift. With --notify true a zone
    /// that drifted is sent as the event dnsm.zone.drift (warning, the
    /// zone and the digest named, one alert per zone), and a zone that
    /// drifted the run before and holds its file again as
    /// dnsm.zone.drift.resolved; what was told is kept in
    /// `$AO_DATA/dnsm/drift.json`. A zone whose provider cannot be read is
    /// said and counted, never drift. Run it on a schedule: `aoex wfen
    /// create schedule --card "check drift" --every 1h`. Exit 0 no drift;
    /// 1 a zone drifted or could not be read; 3 refused.
    #[command(after_long_help = "Examples:\n  aoex dnsm check drift\n  aoex dnsm check drift --zone aomation.net --notify false --output json")]
    Drift {
        /// One zone; empty = every zone with a desired-state file.
        #[arg(long, value_name = "ZONE", default_value = "")]
        zone: String,
        /// Tell the notifier (ntfr) about drift and its end: true | false.
        #[arg(long, value_name = "NOTIFY", default_value_t = true, action = clap::ArgAction::Set)]
        notify: bool,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
}

#[derive(Subcommand)]
enum ImportCmd {
    /// The zone's desired-state file (`$AO_HOME/config/dnsm/zones/<zone>.yaml`) written from what its provider holds, or from a zone file.
    ///
    /// The file names every record set as it is (prune false, cert's
    /// `_acme-challenge` names kept): a plan right after says nothing to
    /// change. A file there already is never overwritten (DNSM1017E). The
    /// types dnsm does not manage are left out and counted. --from
    /// kubernetes writes the names of a cluster's objects into a file of
    /// their own beside it, again and again: a name whose object is gone is
    /// removed by the next apply zone. --dry-run:
    /// the file printed, nothing written. Exit 0; 3 refused.
    #[command(
        after_long_help = "Examples:\n  aoex dnsm import zone --zone aomation.net\n  aoex dnsm import zone --zone lab.example.net --from file --file lab.zone\n  aoex dnsm import zone --zone aomation.net --from kubernetes --cluster okd1 --file objects.json\n  aoex dnsm import zone --zone aomation.net --dry-run true"
    )]
    Zone {
        /// The zone (aomation.net).
        #[arg(long, value_name = "ZONE", required = true)]
        zone: String,
        /// What the records are read from: provider (the zone's provider), file (a zone file, --file), kubernetes (the objects of a cluster as JSON, --file).
        #[arg(long, value_enum, value_name = "FROM", default_value = "provider")]
        from: ImportFrom,
        /// The zone file, or the cluster's Ingresses, Routes, Gateways and Services as its API answers them (JSON; - = standard input); empty = none (--from provider reads the provider).
        #[arg(value_hint = clap::ValueHint::AnyPath, long, value_name = "FILE", default_value = "")]
        file: String,
        /// The provider; empty = the zone's.
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        /// The cluster the objects are of (with --from kubernetes): each cluster has its own file.
        #[arg(long, value_name = "CLUSTER", default_value = "default")]
        cluster: String,
        /// true = an answer without any object counts (with --from kubernetes): every name of the cluster goes.
        #[arg(long = "allow-empty", value_name = "ALLOW_EMPTY", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = false)]
        allow_empty: bool,
        /// true = print the file, write nothing.
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = false)]
        dry_run: bool,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
}

#[derive(Subcommand)]
enum ExportCmd {
    /// A zone's records written out: as a desired-state file (yaml) or a zone file (bind), from its provider or its desired-state file.
    ///
    /// Read only. --file empty = stdout. Exit 0; 3 refused.
    #[command(
        after_long_help = "Examples:\n  aoex dnsm export zone --zone aomation.net\n  aoex dnsm export zone --zone aomation.net --format bind --file aomation.net.zone\n  aoex dnsm export zone --zone aomation.net --from desired --format bind"
    )]
    Zone {
        /// The zone (aomation.net).
        #[arg(long, value_name = "ZONE", required = true)]
        zone: String,
        /// What the records are read from: provider, desired (the zone's desired-state file).
        #[arg(long, value_enum, value_name = "FROM", default_value = "provider")]
        from: ExportFrom,
        /// yaml (a desired-state file) or bind (a zone file).
        #[arg(long, value_enum, value_name = "FORMAT", default_value = "yaml")]
        format: ExportFormat,
        /// The file written; empty = stdout.
        #[arg(value_hint = clap::ValueHint::AnyPath, long, value_name = "FILE", default_value = "")]
        file: String,
        /// The provider; empty = the zone's.
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
    },
}

/// THE RENAMED COMMANDS: old words → the words of today. AO makes a record at
/// the provider, so it is created and deleted (create ↔ delete for what
/// exists only through AO, add ↔ remove for what goes into a list AO keeps —
/// the fleet's rule, op/ao docs/md/commands.md). An old name runs as an alias
/// for one release and says the new one; the call is rewritten before the
/// parser, the policy pass and a four-eyes approval read it.
const RENAMED_COMMANDS: &[(&[&str; 2], &[&str; 2])] = &[(&["add", "record"], &["create", "record"]), (&["remove", "record"], &["delete", "record"])];

/// The call with a renamed command's old words replaced by today's — the
/// command first, or after `run` / `help`, in either syntax order — and the
/// two names (old, new); `None` when the call uses no old name.
fn renamed(argv: &[String]) -> Option<(Vec<String>, String, String)> {
    let at = usize::from(matches!(argv.first().map(String::as_str), Some("run" | "help")));
    let (a, b) = (argv.get(at)?.as_str(), argv.get(at + 1)?.as_str());
    let (old, new) = RENAMED_COMMANDS.iter().find(|(old, _)| (old[0] == a && old[1] == b) || (old[0] == b && old[1] == a))?;
    let mut out = argv[..at].to_vec();
    out.extend(new.iter().map(|w| w.to_string()));
    out.extend_from_slice(&argv[at + 2..]);
    Some((out, old.join(" "), new.join(" ")))
}

fn main() -> ExitCode {
    command_spec::release_main!();
    // the rights the cli spec declares are asked, wherever this program runs
    command_spec::access::declare_spec(include_str!("../../specs/run/cli/cli.yaml"));
    // A RENAMED COMMAND's old name runs as its words of today: this binary
    // again with the call rewritten, after one line that names the new command
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if let Some((now, old, new)) = renamed(&argv) {
        use std::os::unix::process::CommandExt;
        eprintln!("dnsm: `{old}` is `aoex dnsm {new}` now — the old name is an alias for this release only");
        let e = match std::env::current_exe() {
            Ok(exe) => std::process::Command::new(exe).args(&now).exec().to_string(),
            Err(e) => e.to_string(),
        };
        eprintln!("dnsm: {e}");
        return ExitCode::FAILURE;
    }
    let cli = command_spec::clap_bridge::parse_with_policy::<Cli>();
    match run(cli) {
        Ok(code) => code,
        Err(ops::Fail(code, m)) => {
            eprintln!("{m}");
            ExitCode::from(code)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, ops::Fail> {
    use ops::*;
    let env = Env::here();
    match cli.command {
        Top::List { cmd: ListCmd::Zones { provider, output } } => list_zones(&env, &provider, output),
        Top::List { cmd: ListCmd::Records { zone, rtype, name, provider, output } } => list_records(&env, &zone, &rtype, &name, &provider, output),
        Top::List { cmd: ListCmd::Providers { output } } => list_providers(&env, output),
        Top::List { cmd: ListCmd::Audit { zone, limit, output } } => list_audit(&env, &zone, limit, output),
        Top::Show { cmd: ShowCmd::Record { zone, name, rtype, provider, output } } => show_record(&env, &zone, &name, &rtype, &provider, output),
        Top::Plan { cmd: PlanCmd::Zone { zone, file, provider, output } } => plan_zone(&env, &zone, &file, &provider, output),
        Top::Apply { cmd: ApplyCmd::Zone { zone, file, provider, dry_run, approval, output } } => apply_zone(&env, &zone, &file, &provider, dry_run, &approval, output),
        Top::Create { cmd: CreateCmd::Record { zone, name, rtype, value, ttl, provider, dry_run, approval, output } } => {
            one_change(&env, OneChange::Add { value, ttl }, &zone, &name, &rtype, &provider, dry_run, &approval, output)
        }
        Top::Delete { cmd: DeleteCmd::Record { zone, name, rtype, value, provider, dry_run, approval, output } } => {
            one_change(&env, OneChange::Remove { value }, &zone, &name, &rtype, &provider, dry_run, &approval, output)
        }
        Top::Set { cmd: SetCmd::Ttl { zone, name, rtype, ttl, provider, dry_run, approval, output } } => {
            one_change(&env, OneChange::SetTtl { ttl }, &zone, &name, &rtype, &provider, dry_run, &approval, output)
        }
        Top::Show { cmd: ShowCmd::Signing { zone, provider, output } } => show_signing(&env, &zone, &provider, output),
        Top::List { cmd: ListCmd::Steering { zone, name, provider, output } } => list_steering(&env, &zone, &name, &provider, output),
        Top::Set { cmd: SetCmd::Weight { zone, name, rtype, set_id, weight, provider, dry_run, approval, output } } => set_weight(&env, &zone, &name, &rtype, &set_id, weight, &provider, dry_run, &approval, output),
        Top::Set { cmd: SetCmd::Signing { zone, enabled, parent_nameservers, provider, dry_run, approval, output } } => set_signing(&env, &zone, enabled, &parent_nameservers, &provider, dry_run, &approval, output),
        Top::Check { cmd: CheckCmd::Record { zone, name, rtype, value, wait_for, nameservers, provider, output } } => {
            check_record(&env, &zone, &name, &rtype, &value, wait_for, &nameservers, &provider, output)
        }
        Top::Check { cmd: CheckCmd::Zone { zone, file, wait_for, nameservers, output } } => check_zone(&env, &zone, &file, wait_for, &nameservers, output),
        Top::Check { cmd: CheckCmd::Drift { zone, notify, output } } => check_drift(&env, &zone, notify, output),
        Top::Check { cmd: CheckCmd::Dnssec { zone, nameservers, parent_nameservers, output } } => check_dnssec(&env, &zone, &nameservers, &parent_nameservers, output),
        Top::Import { cmd: ImportCmd::Zone { zone, from, file, provider, cluster, allow_empty, dry_run, output } } => import_zone(&env, &zone, from, &file, &provider, Cluster { name: &cluster, allow_empty }, dry_run, output),
        Top::Export { cmd: ExportCmd::Zone { zone, from, format, file, provider } } => export_zone(&env, &zone, from, format, &file, &provider),
        Top::GenMan { out } => gen_man(&out).map(|_| ExitCode::SUCCESS).map_err(|e| Fail(3, e)),
        Top::GenSpecsCli { out } => gen_specs_cli(&out).map(|_| ExitCode::SUCCESS).map_err(|e| Fail(3, e)),
    }
}

fn gen_specs_cli(out: &std::path::Path) -> Result<(), String> {
    use clap::CommandFactory;
    let cmd = command_spec::clap_bridge::with_policy(Cli::command(), "dnsm");
    let spec = command_spec::clap_bridge::dump(&cmd, "dnsm", "aoex-dnsm", false);
    let head = "\
# `dnsm` — CLI surface spec: the valid commands at every level (a
# level's children live under its `commands:` wrapper) and every
# parameter (help/type/default/env/possible values).
# Generated by the binary's gen-specs-cli verb from the live clap tree —
# the Rust source stays the single definition. Regenerate after any CLI
# surface change (like gen-man).
";
    let yaml = spec.to_spec_yaml().map_err(|e| e.to_string())?;
    let yaml = command_spec::stamp_kind_markers(&yaml, &[], &[]);
    if let Some(parent) = out.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(out, format!("{head}{yaml}")).map_err(|e| e.to_string())?;
    println!("wrote {}", out.display());
    Ok(())
}

fn gen_man(out: &std::path::Path) -> Result<(), String> {
    use clap::CommandFactory;
    std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
    fn write(cmd: &clap::Command, name: &str, out: &std::path::Path) -> Result<(), String> {
        let mut buf = Vec::new();
        clap_mangen::Man::new(cmd.clone().name(name.to_string())).render(&mut buf).map_err(|e| e.to_string())?;
        std::fs::write(out.join(format!("{name}.1")), buf).map_err(|e| e.to_string())?;
        for sub in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
            write(sub, &format!("{name}-{}", sub.get_name()), out)?;
        }
        Ok(())
    }
    write(&command_spec::clap_bridge::with_policy(Cli::command(), "dnsm"), "aoex-dnsm", out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    // tests: create record, delete record
    #[test]
    fn a_renamed_commands_old_name_runs_as_the_new_one() {
        for (old, new) in [("add", "create"), ("remove", "delete")] {
            let (now, was, is) = renamed(&a(&[old, "record", "--zone", "z"])).unwrap();
            assert_eq!(now, a(&[new, "record", "--zone", "z"]));
            assert_eq!((was, is), (format!("{old} record"), format!("{new} record")));
            assert_eq!(renamed(&a(&["record", old, "--zone", "z"])).unwrap().0, a(&[new, "record", "--zone", "z"]));
            assert_eq!(renamed(&a(&["run", old, "record"])).unwrap().0, a(&["run", new, "record"]));
            assert_eq!(renamed(&a(&["help", old, "record"])).unwrap().0, a(&["help", new, "record"]));
            assert!(renamed(&a(&[new, "record"])).is_none());
        }
        assert!(renamed(&a(&["add"])).is_none());
        assert!(renamed(&a(&["list", "records"])).is_none());
        // the parser knows the new words and no longer the old ones
        use clap::CommandFactory;
        let c = Cli::command();
        let subs = |v: &str| c.find_subcommand(v).map(|s| s.get_subcommands().map(|x| x.get_name().to_string()).collect::<Vec<_>>());
        assert_eq!(subs("create"), Some(vec!["record".to_string()]));
        assert_eq!(subs("delete"), Some(vec!["record".to_string()]));
        assert!(subs("add").is_none() && subs("remove").is_none());
    }
}
