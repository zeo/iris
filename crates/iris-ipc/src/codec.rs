use serde::de::DeserializeOwned;
use serde::Serialize;
use std::io::{self, Read, Write};
use thiserror::Error;

/// hard cap on a single frame so a corrupt or hostile length prefix can't drive
/// an unbounded allocation. real frames (a stats tick, a rule list) are kilobytes.
pub const MAX_FRAME_LEN: u32 = 8 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("encode/decode: {0}")]
    Bincode(#[from] bincode::Error),
    #[error("frame length {0} exceeds max {MAX_FRAME_LEN}")]
    FrameTooLarge(u32),
}

/// serialize a message into a length-prefixed frame: a 4-byte little-endian
/// length followed by the bincode payload.
pub fn encode<T: Serialize>(msg: &T) -> Result<Vec<u8>, CodecError> {
    let payload = bincode::serialize(msg)?;
    let len = payload.len();
    if len as u64 > MAX_FRAME_LEN as u64 {
        return Err(CodecError::FrameTooLarge(len as u32));
    }
    let mut buf = Vec::with_capacity(4 + len);
    buf.extend_from_slice(&(len as u32).to_le_bytes());
    buf.extend_from_slice(&payload);
    Ok(buf)
}

/// write one framed message to a sync stream
pub fn write_frame<W: Write, T: Serialize>(w: &mut W, msg: &T) -> Result<(), CodecError> {
    let frame = encode(msg)?;
    w.write_all(&frame)?;
    w.flush()?;
    Ok(())
}

/// read one framed message from a sync stream. returns `Ok(None)` on a clean EOF
/// at a frame boundary (peer closed the pipe).
pub fn read_frame<R: Read, T: DeserializeOwned>(r: &mut R) -> Result<Option<T>, CodecError> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_le_bytes(len_buf);
    if len > MAX_FRAME_LEN {
        return Err(CodecError::FrameTooLarge(len));
    }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload)?;
    let msg = bincode::deserialize(&payload)?;
    Ok(Some(msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{ClientMessage, ServerMessage, PROTOCOL_VERSION};
    use iris_core::{Alert, AlertKind, AppId, Direction, Endpoint, Protocol};
    use std::io::Cursor;

    #[test]
    fn frame_roundtrips_through_a_cursor() {
        let msg = ClientMessage::Hello {
            protocol: PROTOCOL_VERSION,
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &msg).unwrap();

        let mut cur = Cursor::new(buf);
        let got: ClientMessage = read_frame(&mut cur).unwrap().unwrap();
        assert_eq!(got, msg);
        // second read hits clean EOF
        let none: Option<ClientMessage> = read_frame(&mut cur).unwrap();
        assert!(none.is_none());
    }

    #[test]
    fn two_frames_read_back_in_order() {
        let a = ClientMessage::Subscribe;
        let b = ClientMessage::Ping { req: 7 };
        let mut buf = Vec::new();
        write_frame(&mut buf, &a).unwrap();
        write_frame(&mut buf, &b).unwrap();

        let mut cur = Cursor::new(buf);
        let ra: ClientMessage = read_frame(&mut cur).unwrap().unwrap();
        let rb: ClientMessage = read_frame(&mut cur).unwrap().unwrap();
        assert_eq!(ra, a);
        assert_eq!(rb, b);
    }

    #[test]
    fn totals_subscription_and_frame_read_back_in_order() {
        let a = ClientMessage::SubscribeTotals;
        let b = ServerMessage::Totals {
            at_ms: 42,
            total_rate_sent: 7,
            total_rate_recv: 9,
            mode: iris_core::FirewallMode::Notify,
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &a).unwrap();
        write_frame(&mut buf, &b).unwrap();

        let mut cur = Cursor::new(buf);
        let ra = read_frame::<_, ClientMessage>(&mut cur).unwrap().unwrap();
        let rb = read_frame::<_, ServerMessage>(&mut cur).unwrap().unwrap();
        assert_eq!(ra, a);
        assert_eq!(rb, b);
    }

    #[test]
    fn alert_roundtrips_through_a_binary_frame() {
        let msg = ServerMessage::Alert(Alert {
            id: 9,
            at_ms: 42,
            kind: AlertKind::NewApp {
                app: AppId::from_path("/usr/bin/browser"),
                remote: Some(Endpoint {
                    addr: "203.0.113.7".parse().unwrap(),
                    port: 443,
                    protocol: Protocol::Tcp,
                }),
                direction: Some(Direction::Outbound),
            },
            acknowledged: false,
        });
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &msg).unwrap();

        let decoded: ServerMessage = read_frame(&mut Cursor::new(buffer)).unwrap().unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn watch_alert_preserves_the_existing_binary_layout() {
        let kind = AlertKind::Watch {
            reason: iris_core::WatchReason::Quota,
            app: None,
            message: "limit".into(),
        };
        // Watch and Quota are variants 3 and 4 in the existing protocol.
        let bytes = bincode::serialize(&(3_u32, 4_u32, None::<AppId>, "limit")).unwrap();
        assert_eq!(bincode::serialize(&kind).unwrap(), bytes);
        assert_eq!(bincode::deserialize::<AlertKind>(&bytes).unwrap(), kind);
    }

    #[test]
    fn tick_carries_the_firewall_mode_through_a_binary_frame() {
        use iris_core::{FirewallMode, StatsTick};
        let msg = ServerMessage::Tick(StatsTick {
            at_ms: 1,
            total_rate_sent: 0,
            total_rate_recv: 0,
            apps: Vec::new(),
            adapters: Vec::new(),
            mode: FirewallMode::Lockdown,
        });
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &msg).unwrap();

        let decoded: ServerMessage = read_frame(&mut Cursor::new(buffer)).unwrap().unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn oversize_length_prefix_is_rejected() {
        let mut framed = (MAX_FRAME_LEN + 1).to_le_bytes().to_vec();
        framed.extend_from_slice(&[0u8; 8]);
        let mut cur = Cursor::new(framed);
        let r: Result<Option<ClientMessage>, _> = read_frame(&mut cur);
        assert!(matches!(r, Err(CodecError::FrameTooLarge(_))));
    }

    #[test]
    fn scoped_timed_rules_and_profiles_survive_a_binary_frame() {
        use crate::message::Reply;
        use iris_core::{FirewallMode, PortRange, Profile, ProfileState, Rule, RuleLifetime, RuleScope};
        let mut timed = Rule::block_outbound(AppId::from_path("/usr/bin/a"));
        timed.lifetime = RuleLifetime::Until { at_ms: 5 };
        timed.scope = RuleScope { ports: Some(PortRange { start: 0, end: 65535 }), ..Default::default() };
        let plain = Rule::block_outbound(AppId::from_path("/usr/bin/b"));
        let profile = |mode| Profile { name: "home".into(), networks: Vec::new(), mode };
        let messages = [
            ServerMessage::Reply { req: 1, result: Reply::Ok },
            ServerMessage::Reply {
                req: 2,
                result: Reply::Profiles(ProfileState {
                    profiles: vec![profile(None), profile(Some(FirewallMode::Lockdown))],
                    ..Default::default()
                }),
            },
        ];
        for rule in [timed, plain] {
            let msg = ClientMessage::AddRule { req: 1, rule };
            let mut buffer = Vec::new();
            write_frame(&mut buffer, &msg).unwrap();
            assert_eq!(read_frame::<_, ClientMessage>(&mut Cursor::new(buffer)).unwrap(), Some(msg));
        }
        for msg in messages {
            let mut buffer = Vec::new();
            write_frame(&mut buffer, &msg).unwrap();
            assert_eq!(read_frame::<_, ServerMessage>(&mut Cursor::new(buffer)).unwrap(), Some(msg));
        }
    }

    #[test]
    fn quotas_survive_a_binary_frame() {
        use crate::message::Reply;
        use iris_core::{Quota, QuotaAction, QuotaLimit, QuotaPeriod};
        let limit = QuotaLimit {
            period: QuotaPeriod::Month,
            bytes: 5_000_000_000,
            reset_day: 3,
            action: QuotaAction::Throttle { bytes_per_sec: 50_000 },
        };
        let set = ClientMessage::SetQuota { req: 1, app: Some(AppId::from_path("/usr/bin/a")), limit: Some(limit) };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &set).unwrap();
        assert_eq!(read_frame::<_, ClientMessage>(&mut Cursor::new(buffer)).unwrap(), Some(set));
        let quota = Quota { app: None, limit, used: 7, period_start_ms: 1, period_end_ms: 2 };
        let listed = ServerMessage::Reply { req: 2, result: Reply::Quotas(vec![quota]) };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &listed).unwrap();
        assert_eq!(read_frame::<_, ServerMessage>(&mut Cursor::new(buffer)).unwrap(), Some(listed));
    }
}
