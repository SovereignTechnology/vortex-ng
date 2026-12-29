//! Host names, and what other hosts say.

/// `text` for the terminal, each control character replaced: an error can carry the words of a server or a relay, which
/// could otherwise write over what is on the screen.
pub fn plain(text: &str) -> String {
    let plain = |c: char| if c.is_control() { '?' } else { c };
    text.chars().map(plain).collect()
}

/// What is said of an onion address where only an ordinary connection is made, as to the user's own nodes.
pub const ONION_REFUSED: &str = "an onion address is not reached from here, and to look it up would tell the system's \
                                 DNS: give the local end of a tunnel to it";

/// Whether `host` is an onion name, however it is written.
pub fn is_onion(host: &str) -> bool {
    host.trim_end_matches('.')
        .to_ascii_lowercase()
        .ends_with(".onion")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_onion_name_is_known_however_it_is_written() {
        for (host, onion) in [
            ("node.onion", true),
            ("NODE.Onion", true),
            ("node.onion.", true),
            ("onion", false),
            ("onion.example.org", false),
            ("127.0.0.1", false),
        ] {
            assert_eq!(is_onion(host), onion, "{host}");
        }
    }
}
