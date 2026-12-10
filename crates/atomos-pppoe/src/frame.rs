// SPDX-License-Identifier: Apache-2.0

//! The frames both wires carry, read and written: Ethernet, PPPoE's two
//! stages and PPP's control packets, each as its RFC lays it out, and nothing
//! a session needs that is not here.

/// An Ethernet frame's source, type and payload.
#[must_use]
pub fn ethernet(frame: &[u8]) -> Option<([u8; 6], u16, &[u8])> {
    let source = frame.get(6..12)?.try_into().ok()?;
    let ethertype = u16::from_be_bytes(frame.get(12..14)?.try_into().ok()?);
    Some((source, ethertype, frame.get(14..)?))
}

/// An Ethernet frame from `from` to `to`.
#[must_use]
pub fn ethernet_frame(to: [u8; 6], from: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend(to);
    frame.extend(from);
    frame.extend(ethertype.to_be_bytes());
    frame.extend(payload);
    frame
}

/// A discovery packet's tags, each its kind and value.
pub type Tags<'a> = Vec<(u16, &'a [u8])>;

/// A PPPoE discovery packet's code, session and tags.
#[must_use]
pub fn pppoe(payload: &[u8]) -> Option<(u8, u16, Tags<'_>)> {
    let (code, session, body) = header(payload)?;
    let mut tags = Vec::new();
    let mut rest = body;
    while rest.len() >= 4 {
        let kind = u16::from_be_bytes([rest[0], rest[1]]);
        let length = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        let value = rest.get(4..4 + length)?;
        tags.push((kind, value));
        rest = &rest[4 + length..];
    }
    Some((code, session, tags))
}

/// A PPPoE header: version and type one, the code, the session, and the body
/// as long as its length says.
#[must_use]
pub fn header(payload: &[u8]) -> Option<(u8, u16, &[u8])> {
    if *payload.first()? != 0x11 {
        return None;
    }
    let code = *payload.get(1)?;
    let session = u16::from_be_bytes(payload.get(2..4)?.try_into().ok()?);
    let length = usize::from(u16::from_be_bytes(payload.get(4..6)?.try_into().ok()?));
    Some((code, session, payload.get(6..6 + length)?))
}

/// A PPPoE packet: the header around `body`.
#[must_use]
pub fn pppoe_packet(code: u8, session: u16, body: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x11, code];
    packet.extend(session.to_be_bytes());
    packet.extend(u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
    packet.extend(body);
    packet
}

/// A discovery packet's body: its tags, each its kind, its length and its
/// value.
#[must_use]
pub fn tags(tags: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (kind, value) in tags {
        body.extend(kind.to_be_bytes());
        body.extend(u16::try_from(value.len()).unwrap_or(u16::MAX).to_be_bytes());
        body.extend(*value);
    }
    body
}

/// A PPP control packet's protocol, code, identifier and data.
#[must_use]
pub fn control(ppp: &[u8]) -> Option<(u16, u8, u8, &[u8])> {
    let protocol = u16::from_be_bytes(ppp.get(0..2)?.try_into().ok()?);
    let code = *ppp.get(2)?;
    let id = *ppp.get(3)?;
    let length = usize::from(u16::from_be_bytes(ppp.get(4..6)?.try_into().ok()?));
    Some((protocol, code, id, ppp.get(6..length.checked_add(2)?)?))
}

/// A PPP control packet: the protocol, the code, the identifier, the length,
/// and the data.
#[must_use]
pub fn control_packet(protocol: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut ppp = protocol.to_be_bytes().to_vec();
    ppp.extend([code, id]);
    ppp.extend(
        u16::try_from(data.len() + 4)
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    ppp.extend(data);
    ppp
}

/// The options of a configure packet, each kind and value.
#[must_use]
pub fn options(data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut found = Vec::new();
    let mut rest = data;
    while rest.len() >= 2 {
        let length = usize::from(rest[1]);
        if length < 2 || length > rest.len() {
            break;
        }
        found.push((rest[0], &rest[2..length]));
        rest = &rest[length..];
    }
    found
}

/// An option, written.
#[must_use]
pub fn option(kind: u8, value: &[u8]) -> Vec<u8> {
    let mut written = vec![kind, u8::try_from(value.len() + 2).unwrap_or(u8::MAX)];
    written.extend(value);
    written
}

/// What a PAP request says: the account and the password.
#[must_use]
pub fn pap(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let account_length = usize::from(*data.first()?);
    let account = data.get(1..1 + account_length)?;
    let password_length = usize::from(*data.get(1 + account_length)?);
    let start = 2 + account_length;
    let password = data.get(start..start + password_length)?;
    Some((account, password))
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::num::{u8 as byte, u16 as word};

    use super::{
        control, control_packet, ethernet, ethernet_frame, header, option, options, pap, pppoe,
        pppoe_packet, tags,
    };

    #[test]
    fn another_version_and_an_option_cut_short_read_as_nothing_more() {
        // A PPPoE header of another version or type is not read.
        assert_eq!(header(&[0x21, 0x09, 0, 0, 0, 0]), None);
        assert_eq!(header(&[0x11, 0x09, 0, 1, 0, 0]), Some((0x09, 1, &[][..])));
        // An option shorter than its own kind and length, or longer than
        // what is left, ends what is read.
        let first: (u8, &[u8]) = (1, &[0xAA, 0xBB]);
        assert_eq!(options(&[1, 4, 0xAA, 0xBB, 3, 1]), [first]);
        assert_eq!(options(&[1, 4, 0xAA, 0xBB, 3, 9, 0]), [first]);
    }

    proptest::proptest! {
        /// Whatever arrives on either wire -- anybody on the segment can send
        /// it -- each reader ends in what it read or in nothing.
        #[test]
        fn no_frame_makes_a_reader_panic(bytes in vec(byte::ANY, 0..300)) {
            let _ = ethernet(&bytes);
            let _ = pppoe(&bytes);
            let _ = header(&bytes);
            let _ = control(&bytes);
            let _ = options(&bytes);
            let _ = pap(&bytes);
        }

        /// What is written is read back as it was written, at every layer.
        #[test]
        fn a_frame_written_is_read_back(
            to in proptest::array::uniform6(byte::ANY),
            from in proptest::array::uniform6(byte::ANY),
            ethertype in word::ANY,
            code in byte::ANY,
            session in word::ANY,
            written in vec((word::ANY, vec(byte::ANY, 0..40)), 0..8),
        ) {
            let written: Vec<(u16, &[u8])> =
                written.iter().map(|(kind, value)| (*kind, value.as_slice())).collect();
            let packet = pppoe_packet(code, session, &tags(&written));
            let frame = ethernet_frame(to, from, ethertype, &packet);
            let (source, read_type, payload) = ethernet(&frame).expect("a frame");
            proptest::prop_assert_eq!(source, from);
            proptest::prop_assert_eq!(read_type, ethertype);
            let (read_code, read_session, read_tags) = pppoe(payload).expect("a packet");
            proptest::prop_assert_eq!((read_code, read_session), (code, session));
            proptest::prop_assert_eq!(read_tags, written);
        }

        /// A control packet and its options, and a PAP request, the same.
        #[test]
        fn a_control_packet_written_is_read_back(
            protocol in word::ANY,
            code in byte::ANY,
            id in byte::ANY,
            written in vec((byte::ANY, vec(byte::ANY, 0..30)), 0..8),
            account in vec(byte::ANY, 0..255),
            password in vec(byte::ANY, 0..255),
        ) {
            let data: Vec<u8> = written
                .iter()
                .flat_map(|(kind, value)| option(*kind, value))
                .collect();
            let packet = control_packet(protocol, code, id, &data);
            let (read_protocol, read_code, read_id, read_data) =
                control(&packet).expect("a control packet");
            proptest::prop_assert_eq!((read_protocol, read_code, read_id), (protocol, code, id));
            proptest::prop_assert_eq!(read_data, data.as_slice());
            let read_options = options(read_data);
            let expected: Vec<(u8, &[u8])> =
                written.iter().map(|(kind, value)| (*kind, value.as_slice())).collect();
            proptest::prop_assert_eq!(read_options, expected);

            let mut request = vec![u8::try_from(account.len()).expect("under 256")];
            request.extend(&account);
            request.push(u8::try_from(password.len()).expect("under 256"));
            request.extend(&password);
            proptest::prop_assert_eq!(
                pap(&request),
                Some((account.as_slice(), password.as_slice()))
            );
        }
    }
}
