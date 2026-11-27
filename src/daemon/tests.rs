use std::{
    future, io, iter,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};

use gotatun::{
    device::{Device, DeviceBuilder, Peer},
    packet::{Ip, Packet, PacketBufPool},
    tun::{IpRecv, IpSend, MtuWatcher},
    udp::socket::UdpSocketFactory,
    x25519::{PublicKey, StaticSecret},
};
use tokio::{
    sync::{Mutex, mpsc, oneshot},
    time::{Instant, timeout},
};

use super::{
    HostPeer, endpoint_to_set, needs_lookup, random_router_id, resolve_peer_endpoint_with,
};
use crate::babel::driver::Input;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn secret(n: u8) -> StaticSecret {
    StaticSecret::from([n; 32])
}

fn public(n: u8) -> PublicKey {
    PublicKey::from(&secret(n))
}

struct DummyTun;

impl IpSend for DummyTun {
    async fn send(&mut self, _packet: Packet<Ip>) -> io::Result<()> {
        Ok(())
    }
}

impl IpRecv for DummyTun {
    async fn recv<'a>(
        &'a mut self,
        _pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        future::pending::<()>().await;
        Ok(iter::empty())
    }

    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::new(1400)
    }
}

async fn test_device(
    id: u8,
    peers: Vec<Peer>,
) -> Arc<Device<(UdpSocketFactory, DummyTun, DummyTun)>> {
    let device = DeviceBuilder::new()
        .with_default_udp()
        .with_ip_pair(DummyTun, DummyTun)
        .with_private_key(secret(id))
        .with_listen_port(0)
        .with_peers(peers)
        .build()
        .await
        .unwrap();
    Arc::new(device)
}

#[test]
fn quiet_peers_are_looked_up() {
    // Nothing received yet.
    assert!(needs_lookup(0, 0));
    // Bytes already received before the first look: the peer has roamed in.
    assert!(!needs_lookup(0, 100));
    // Bytes received since the last look: the endpoint is in use.
    assert!(!needs_lookup(100, 200));
    // None received.
    assert!(needs_lookup(100, 100));
}

#[test]
fn endpoint_is_replaced_only_when_it_is_not_among_the_results() {
    let resolved = [addr("203.0.113.5:51820"), addr("[2001:db8::5]:51820")];

    // No endpoint yet: take the first result.
    assert_eq!(endpoint_to_set(None, &resolved), Some(resolved[0]));

    // Among the results, in any position.
    assert_eq!(endpoint_to_set(Some(resolved[0]), &resolved), None);
    assert_eq!(endpoint_to_set(Some(resolved[1]), &resolved), None);

    // The right address on another port, as NAT can make it, is replaced: only the endpoint of a
    // quiet peer is looked at, so that port isn't working.
    assert_eq!(
        endpoint_to_set(Some(addr("203.0.113.5:40000")), &resolved),
        Some(resolved[0])
    );

    // A mapped form of the same address is the same address.
    assert_eq!(
        endpoint_to_set(Some(addr("[::ffff:203.0.113.5]:51820")), &resolved),
        None
    );
    assert_eq!(
        endpoint_to_set(Some(addr("[::ffff:203.0.113.5]:40000")), &resolved),
        Some(resolved[0])
    );

    // Gone from the results.
    assert_eq!(
        endpoint_to_set(Some(addr("198.51.100.7:51820")), &resolved),
        Some(resolved[0])
    );

    // An empty answer leaves it alone.
    assert_eq!(endpoint_to_set(Some(addr("198.51.100.7:51820")), &[]), None);
    assert_eq!(endpoint_to_set(None, &[]), None);
}

#[test]
fn router_ids_are_random() {
    assert_ne!(random_router_id(), random_router_id());
}

/// Failed initial lookups retry with exponential backoff capped at 60 s when periodic
/// re-resolution is disabled, then stop once resolved.
#[tokio::test(start_paused = true)]
async fn initial_lookup_retries_with_backoff_and_stops_when_reresolve_disabled() {
    let peer_key = public(2);
    let device = test_device(1, vec![Peer::new(peer_key)]).await;
    let (inputs, mut inputs_rx) = mpsc::channel(8);

    let target = addr("203.0.113.5:51820");
    let times = Arc::new(Mutex::new(Vec::new()));
    let times_clone = times.clone();
    let mut attempt = 0usize;

    let peer = HostPeer {
        public_key: peer_key,
        host: "peer.example.com".to_owned(),
        port: 51820,
        last_rx_bytes: 0,
    };

    resolve_peer_endpoint_with(
        device.clone(),
        inputs,
        peer,
        None,
        async move |_host, _port| {
            times_clone.lock().await.push(Instant::now());
            attempt += 1;
            match attempt {
                // Empty result counts as not yet resolved.
                2 => Ok(Vec::new()),
                1..=8 => Err(io::Error::other("temporary DNS failure")),
                _ => Ok(vec![target]),
            }
        },
    )
    .await;

    let times = times.lock().await;
    let gaps: Vec<_> = times.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps, [1, 2, 4, 8, 16, 32, 60, 60].map(Duration::from_secs));

    assert_eq!(device.peers().await[0].peer.endpoint, Some(target));
    assert!(matches!(
        inputs_rx.try_recv(),
        Ok(Input::AddNeighbour(key)) if key == peer_key
    ));
    assert!(inputs_rx.try_recv().is_err());

    device.stop().await;
}

/// Initial lookup backoff caps at `reresolve_interval`, and once an endpoint is set, later lookups
/// (including after failures) stay on `reresolve_interval`.
#[tokio::test(start_paused = true)]
async fn initial_lookup_backoff_caps_at_reresolve_interval_and_reresolves_quiet_peer() {
    let peer_key = public(2);
    let device = test_device(1, vec![Peer::new(peer_key)]).await;
    let (inputs, mut inputs_rx) = mpsc::channel(8);

    let first = addr("203.0.113.5:51820");
    let second = addr("203.0.113.6:51820");
    let third = addr("203.0.113.7:51820");
    let times = Arc::new(Mutex::new(Vec::new()));
    let times_clone = times.clone();
    let (done_tx, done_rx) = oneshot::channel();
    let mut done_tx = Some(done_tx);
    let mut attempt = 0usize;

    let peer = HostPeer {
        public_key: peer_key,
        host: "peer.example.com".to_owned(),
        port: 51820,
        last_rx_bytes: 0,
    };

    let task = tokio::spawn(resolve_peer_endpoint_with(
        device.clone(),
        inputs,
        peer,
        Some(Duration::from_secs(15)),
        async move |_host, _port| {
            times_clone.lock().await.push(Instant::now());
            attempt += 1;
            match attempt {
                1..=5 => Err(io::Error::other("temporary DNS failure")),
                6 => Ok(vec![first]),
                7 => Ok(vec![second]),
                8 => Err(io::Error::other("later DNS failure")),
                9 => Ok(vec![third]),
                _ => {
                    if let Some(tx) = done_tx.take() {
                        let _ = tx.send(());
                    }
                    future::pending().await
                }
            }
        },
    ));

    done_rx.await.unwrap();
    task.abort();

    let times = times.lock().await;
    let gaps: Vec<_> = times.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(
        gaps,
        [1, 2, 4, 8, 15, 15, 15, 15, 15].map(Duration::from_secs)
    );

    assert_eq!(device.peers().await[0].peer.endpoint, Some(third));
    // Added to Babel only once, when the endpoint was first set.
    assert!(matches!(
        inputs_rx.try_recv(),
        Ok(Input::AddNeighbour(key)) if key == peer_key
    ));
    assert!(inputs_rx.try_recv().is_err());

    device.stop().await;
}

/// If a peer roams in with an authenticated WireGuard packet while a DNS lookup is in flight,
/// the lookup's result must not overwrite the live endpoint.
#[tokio::test]
async fn roaming_during_lookup_is_not_overwritten() {
    for initial_endpoint in [None, Some(addr("198.51.100.1:51820"))] {
        let mut peer_b = Peer::new(public(2));
        peer_b.endpoint = initial_endpoint;
        let device_a = test_device(1, vec![peer_b]).await;
        let port_a = device_a.read(async |d| d.listen_port()).await;

        let mut peer_a = Peer::new(public(1));
        peer_a.endpoint = Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            port_a,
        )));
        let device_b = test_device(2, vec![peer_a]).await;

        let (inputs, mut inputs_rx) = mpsc::channel(8);
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let mut started_tx = Some(started_tx);
        let mut release_rx = Some(release_rx);

        let peer = HostPeer {
            public_key: public(2),
            host: "peer.example.com".to_owned(),
            port: 51820,
            last_rx_bytes: 0,
        };

        let stale_dns = addr("198.51.100.9:51820");
        let task = tokio::spawn(resolve_peer_endpoint_with(
            device_a.clone(),
            inputs,
            peer,
            None,
            async move |_host, _port| {
                if let Some(tx) = started_tx.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = release_rx.take() {
                    let _ = rx.await;
                }
                Ok(vec![stale_dns])
            },
        ));

        started_rx.await.unwrap();

        // While the lookup is suspended, peer B completes a handshake to A, setting A's live
        // endpoint and increasing rx_bytes.
        timeout(Duration::from_secs(5), device_b.force_handshake(&public(1)))
            .await
            .unwrap()
            .unwrap();

        let before_release = device_a.peers().await;
        let roamed = before_release[0]
            .peer
            .endpoint
            .expect("handshake should set A's endpoint for B");
        assert!(before_release[0].stats.rx_bytes > 0);
        assert_ne!(roamed, stale_dns);

        // Now let the in-flight lookup finish with a different address.
        release_tx.send(()).unwrap();
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(device_a.peers().await[0].peer.endpoint, Some(roamed));
        assert!(matches!(
            inputs_rx.try_recv(),
            Ok(Input::AddNeighbour(key)) if key == public(2)
        ));

        device_b.stop().await;
        device_a.stop().await;
    }
}
