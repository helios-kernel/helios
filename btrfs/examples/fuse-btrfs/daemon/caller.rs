//! Caller credentials for Linux privilege-stripping checks.
//!
//! Linux's `setattr_should_drop_suidgid`, `setattr_should_drop_sgid`
//! (`fs/attr.c`) and `posix_acl_update_mode` (`fs/posix_acl.c`) inspect the
//! calling thread's group membership (`in_group_p`) and `CAP_FSETID`
//! capability. FUSE's request header carries `uid`, `gid` (fsuid/fsgid) and
//! `pid` (the blocked caller's thread ID), from which `/proc/<tid>/status`
//! yields supplementary `Groups:` and effective capabilities `CapEff:` on
//! demand.

use fuser::Request;

/// `CAP_FSETID` in `include/uapi/linux/capability.h`.
const CAP_FSETID_BIT: u32 = 4;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ResolvedCredentials {
    groups: Vec<u32>,
    cap_fsetid: bool,
}

/// Credentials of the caller making a FUSE request, resolved lazily from
/// `/proc/<tid>/status` only when a privilege check depends on supplementary
/// groups or `CAP_FSETID`.
#[derive(Clone, Debug)]
pub struct Caller {
    gid: Option<u32>,
    pid: Option<u32>,
    resolved: Option<ResolvedCredentials>,
}

impl Caller {
    pub fn from_request(req: &Request) -> Self {
        let pid = req.pid();
        Self {
            gid: req.gid(),
            pid: (pid != 0).then_some(pid),
            resolved: None,
        }
    }

    #[cfg(test)]
    pub fn explicit(gid: Option<u32>, groups: Vec<u32>, cap_fsetid: bool) -> Self {
        Self {
            gid,
            pid: None,
            resolved: Some(ResolvedCredentials { groups, cap_fsetid }),
        }
    }

    #[cfg(test)]
    pub fn root() -> Self {
        Self::explicit(Some(0), Vec::new(), true)
    }

    /// Whether the caller belongs to group `gid` (primary fsgid or any
    /// supplementary group), matching Linux's `vfsgid_in_group_p`.
    pub fn in_group(&mut self, gid: u32) -> bool {
        if self.gid == Some(gid) {
            return true;
        }
        self.resolve().groups.contains(&gid)
    }

    /// Whether the caller holds `CAP_FSETID` in its effective capability set.
    pub fn has_cap_fsetid(&mut self) -> bool {
        self.resolve().cap_fsetid
    }

    /// Matches Linux's `in_group_or_capable` (`fs/inode.c`) for `CAP_FSETID`.
    pub fn in_group_or_capable(&mut self, gid: u32) -> bool {
        if self.gid == Some(gid) {
            return true;
        }
        let creds = self.resolve();
        creds.cap_fsetid || creds.groups.contains(&gid)
    }

    fn resolve(&mut self) -> &ResolvedCredentials {
        let pid = self.pid;
        self.resolved.get_or_insert_with(|| match pid {
            Some(pid) => read_proc_status(pid),
            None => ResolvedCredentials::default(),
        })
    }
}

fn read_proc_status(pid: u32) -> ResolvedCredentials {
    let path = format!("/proc/{pid}/status");
    match std::fs::read_to_string(&path) {
        Ok(contents) => parse_proc_status(&contents),
        Err(error) => {
            tracing::debug!(pid, %error, "could not read caller credentials from {path}");
            ResolvedCredentials::default()
        }
    }
}

/// Parses `Groups:` and `CapEff:` from Linux's `/proc/<tid>/status`
/// (`fs/proc/array.c`).
fn parse_proc_status(status: &str) -> ResolvedCredentials {
    let mut creds = ResolvedCredentials::default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Groups:") {
            creds.groups = rest
                .split_ascii_whitespace()
                .filter_map(|token| token.parse::<u32>().ok())
                .collect();
        } else if let Some(rest) = line.strip_prefix("CapEff:")
            && let Ok(mask) = u64::from_str_radix(rest.trim(), 16)
        {
            creds.cap_fsetid = (mask & (1_u64 << CAP_FSETID_BIT)) != 0;
        }
    }
    creds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_groups_and_cap_fsetid_from_proc_status() {
        let unprivileged = "\
Name:\txfs_io
Uid:\t1000\t1000\t1000\t1000
Gid:\t1000\t1000\t1000\t1000
Groups:\t4 27 100 1000 
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t0000000000000000
";
        assert_eq!(
            parse_proc_status(unprivileged),
            ResolvedCredentials {
                groups: vec![4, 27, 100, 1000],
                cap_fsetid: false,
            }
        );

        let with_cap_fsetid = "\
Groups:\t
CapEff:\t0000000000000010
";
        assert_eq!(
            parse_proc_status(with_cap_fsetid),
            ResolvedCredentials {
                groups: Vec::new(),
                cap_fsetid: true,
            }
        );

        let other_caps_only = "\
Groups:\t0 
CapEff:\t000001ffffffffef
";
        assert_eq!(
            parse_proc_status(other_caps_only),
            ResolvedCredentials {
                groups: vec![0],
                cap_fsetid: false,
            }
        );
    }

    #[test]
    fn caller_checks_primary_group_supplementary_groups_and_cap_fsetid() {
        let mut unpriv = Caller::explicit(Some(101), vec![200, 300], false);
        assert!(unpriv.in_group(101));
        assert!(unpriv.in_group(200));
        assert!(!unpriv.in_group(100));
        assert!(!unpriv.has_cap_fsetid());
        assert!(unpriv.in_group_or_capable(101));
        assert!(unpriv.in_group_or_capable(300));
        assert!(!unpriv.in_group_or_capable(100));

        let mut priv_caller = Caller::explicit(Some(101), Vec::new(), true);
        assert!(!priv_caller.in_group(100));
        assert!(priv_caller.has_cap_fsetid());
        assert!(priv_caller.in_group_or_capable(100));
    }

    #[test]
    fn reads_current_process_proc_status() {
        let pid = std::process::id();
        let creds = read_proc_status(pid);
        // Verify `/proc/<pid>/status` was readable and parsed cleanly.
        let raw = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        assert_eq!(creds, parse_proc_status(&raw));
    }
}
