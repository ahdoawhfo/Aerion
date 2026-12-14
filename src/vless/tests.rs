use super::*;

const UUID: &str = "a3482e88-686a-4a58-8126-99c9df64b7bf";

#[tokio::test]
async fn revoked_idle_vision_closes_both_tcp_writers() -> Result<()> {
    let incoming = TcpListener::bind("127.0.0.1:0").await?;
    let local = TcpStream::connect(incoming.local_addr()?).await?;
    let (stream, _) = incoming.accept().await?;
    let outgoing = TcpListener::bind("127.0.0.1:0").await?;
    let remote = TcpStream::connect(outgoing.local_addr()?).await?;
    let (mut target, _) = outgoing.accept().await?;
    let core = ProxyCore::from_credentials("secret", &[]);
    let session = core.authenticate("secret").await?;
    let relay = tokio::spawn(relay_vision_server_counted(
        stream,
        remote,
        session,
        parse_uuid(UUID)?,
        Arc::new(VisionControl::default()),
    ));
    core.cancel_all_sessions();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        assert!(relay.await?.is_err());
        let mut local = local;
        assert_eq!(local.read(&mut [0u8; 1]).await?, 0);
        assert_eq!(target.read(&mut [0u8; 1]).await?, 0);
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn request_roundtrip() -> Result<()> {
    let target = ProxyTarget::Domain("example.com".to_string(), 443);
    let mut bytes = Vec::new();
    write_vless_request(&mut bytes, &parse_uuid(UUID)?, CMD_TCP, &target, "").await?;
    let request = read_vless_request(&mut bytes.as_slice()).await?;
    assert_eq!(request.user, parse_uuid(UUID)?);
    assert_eq!(request.command, CMD_TCP);
    assert_eq!(request.target, target);
    Ok(())
}

mod xray;

#[tokio::test]
async fn udp_does_not_require_one_reply_per_request() -> Result<()> {
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let target = ProxyTarget::Ip(udp.local_addr()?);
    let (mut client, stream) = tokio::io::duplex(256);
    let core = ProxyCore::from_credentials("secret", &[]);
    let session = core.authenticate("secret").await?;
    let relay = tokio::spawn(relay_vless_udp(stream, target, session));
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        write_vless_udp_frame(&mut client, b"first").await?;
        write_vless_udp_frame(&mut client, b"second").await?;
        let mut buf = [0; 32];
        let (n, peer) = udp.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], b"first");
        let (n, same) = udp.recv_from(&mut buf).await?;
        assert_eq!(same, peer);
        assert_eq!(&buf[..n], b"second");
        for data in [b"one", b"two", b"end"] {
            udp.send_to(data, peer).await?;
            assert_eq!(read_vless_udp_frame(&mut client).await?.unwrap(), data);
        }
        core.cancel_all_sessions();
        assert!(relay.await?.is_err());
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    let stats = core.snapshot().await;
    assert_eq!(stats[0].upload_bytes, 11);
    assert_eq!(stats[0].download_bytes, 9);
    assert!(read_vless_udp_frame(&mut &[0u8][..]).await.is_err());
    Ok(())
}

#[tokio::test]
async fn response_header_can_follow_upload_and_never_reaches_application() -> Result<()> {
    let (io, mut peer) = tokio::io::duplex(1);
    let mut stream = ResponseStream::new(io);
    let server = async {
        let mut data = [0; 4];
        peer.read_exact(&mut data).await?;
        assert_eq!(&data, b"ping");
        peer.write_all(b"\x00\x03addpong").await?;
        Ok::<_, anyhow::Error>(())
    };
    let client = async {
        stream.write_all(b"ping").await?;
        let mut data = [0; 4];
        stream.read_exact(&mut data).await?;
        assert_eq!(&data, b"pong");
        Ok::<_, anyhow::Error>(())
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::try_join!(client, server)
    })
    .await??;
    for bytes in [&b"\x01\x00payload"[..], b"\x00", b"\x00\x02a"] {
        let mut reader = ResponseStream::new(bytes);
        let mut buf = Vec::new();
        assert!(reader.read_to_end(&mut buf).await.is_err());
        assert!(buf.is_empty());
    }
    Ok(())
}

#[test]
fn vision_flow_accepts_xudp_mux_but_rejects_unframed_udp() -> Result<()> {
    let user = parse_uuid(UUID)?;
    for command in [CMD_TCP, CMD_MUX] {
        let request = VlessRequest {
            user,
            command,
            target: vless_xudp::mux_target(),
            flow: FLOW_XTLS_RPRX_VISION.to_string(),
        };
        validate_flow(&request, FLOW_XTLS_RPRX_VISION)?;
        assert!(validate_flow(&request, "").is_err());
    }
    let mut request = VlessRequest {
        user,
        command: CMD_UDP,
        target: vless_xudp::mux_target(),
        flow: FLOW_XTLS_RPRX_VISION.to_string(),
    };
    assert!(validate_flow(&request, FLOW_XTLS_RPRX_VISION).is_err());
    request.flow.clear();
    validate_flow(&request, FLOW_XTLS_RPRX_VISION)?;
    request.command = CMD_MUX;
    validate_flow(&request, FLOW_XTLS_RPRX_VISION)?;
    request.command = CMD_TCP;
    assert!(validate_flow(&request, FLOW_XTLS_RPRX_VISION).is_err());
    Ok(())
}

#[tokio::test]
async fn vision_and_empty_flow_xudp_relay_multiple_udp_packets() -> Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for flow in [FLOW_XTLS_RPRX_VISION, ""] {
            let echo = UdpSocket::bind("127.0.0.1:0").await?;
            let destination = ProxyTarget::Ip(echo.local_addr()?);
            let echo_task = tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                for _ in 0..12 {
                    let (length, peer) = echo.recv_from(&mut buffer).await?;
                    echo.send_to(&buffer[..length], peer).await?;
                }
                Ok::<(), std::io::Error>(())
            });
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let mut client = TcpStream::connect(listener.local_addr()?).await?;
            let (server, peer) = listener.accept().await?;
            let core = ProxyCore::from_credentials(UUID, &[]);
            let server_task = tokio::spawn(handle_vless_stream(
                Box::new(server),
                core,
                FLOW_XTLS_RPRX_VISION.to_string(),
                peer,
                Some(Arc::new(VisionControl::default())),
            ));
            let user = parse_uuid(UUID)?;
            write_vless_request(&mut client, &user, CMD_MUX, &vless_xudp::mux_target(), flow)
                .await?;
            let (reader, mut writer) = client.into_split();
            let reader = ResponseStream::new(reader);
            let mut reader: Box<dyn AsyncRead + Unpin + Send> = if flow.is_empty() {
                Box::new(reader)
            } else {
                Box::new(vless_vision::VisionReader::new(reader, user))
            };
            let mut encoder =
                vless_vision::VisionEncoder::with_control(user, Arc::new(VisionControl::default()));
            for index in 0..12u8 {
                let payload = vec![index; 100 + usize::from(index)];
                let frame =
                    vless_xudp::encode_client_packet(&destination, &payload, index == 0, &[9; 8])?;
                let encoded = if flow.is_empty() {
                    frame
                } else {
                    encoder.encode(&frame)?
                };
                for fragment in encoded.chunks(7) {
                    writer.write_all(fragment).await?;
                }
                let (source, response) = vless_xudp::read_response_packet(&mut reader)
                    .await?
                    .context("missing XUDP response")?;
                assert_eq!(source, destination);
                assert_eq!(response, payload);
            }
            writer.shutdown().await?;
            drop(reader);
            server_task.await??;
            echo_task.await??;
        }
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    Ok(())
}
