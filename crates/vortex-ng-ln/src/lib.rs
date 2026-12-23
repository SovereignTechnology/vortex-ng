//! Lightning for vortex-ng: an LND node's wallet as a source of coins ([`lnd`], ADR 0008), and channels
//! funded by a CoinJoin's taker output ([`funding`], ADR 0004).
//!
//! [`funding::ChannelFunder`] follows `docs/jmp/jmp-draft-channel-funding-outputs.md`: the taker never signs
//! its inputs before the peer's `funding_signed`. LND implements it (taproot and anchors channels); Core
//! Lightning and LDK are to follow.

pub mod funding;
pub mod lnd;
