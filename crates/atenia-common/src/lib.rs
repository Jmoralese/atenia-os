//! Shared foundations for the AtenIA OS components.
//!
//! Every daemon and tool of AtenIA OS depends on this crate for what they all
//! need in the same way. Today it only defines the directory name used under
//! the FHS and XDG base directories; layered configuration, path helpers,
//! logging setup and credentials are added by later tasks.

/// Name of the directory AtenIA OS uses under each FHS and XDG base directory,
/// for example `/etc/atenia`, `/var/lib/atenia` or `$XDG_STATE_HOME/atenia`.
pub const DIR_NAME: &str = "atenia";

#[cfg(test)]
mod tests {
    use super::DIR_NAME;
    use std::path::{Component, Path};

    #[test]
    fn dir_name_is_one_portable_path_component() {
        // POSIX portable filename characters, lower case only, so the name is
        // the same on every file system and never needs quoting.
        assert!(
            DIR_NAME
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'),
            "{DIR_NAME:?} has characters outside the portable set"
        );
        let components: Vec<_> = Path::new(DIR_NAME).components().collect();
        assert_eq!(components, [Component::Normal(DIR_NAME.as_ref())]);
    }
}
