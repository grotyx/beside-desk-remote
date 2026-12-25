#![cfg(target_os = "linux")]

use std::{
    process::Command,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use rc_audio::{AudioError, SAMPLE_RATE, capture, output};

#[test]
#[ignore = "requires a private, null-sink-only PulseAudio server configured by the test runner"]
fn private_monitor_round_trip_and_default_change() {
    let server = std::env::var("PULSE_SERVER").expect("explicit private PulseAudio socket");
    assert!(server.starts_with("unix:/") && std::env::var_os("RC_PRIVATE_PULSE_TEST").is_some());
    let pactl = std::env::var_os("RC_TEST_PACTL").unwrap_or_else(|| "pactl".into());
    let command = |args: &[&str]| {
        let result = Command::new(&pactl).args(args).output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap()
    };
    let sinks = command(&["list", "short", "sinks"]);
    assert_eq!(sinks.lines().count(), 2);
    for sink in sinks.lines() {
        assert!(sink.contains("module-null-sink.c"));
    }
    command(&["set-default-sink", "rc_audio_test"]);
    command(&["set-default-source", "rc_audio_other.monitor"]);
    let (heard, listen) = mpsc::sync_channel(1);
    let (stall, stall_requested) = mpsc::sync_channel(1);
    let (heard_after_stall, recovered) = mpsc::sync_channel(1);
    let mut heard_after_stall = Some(heard_after_stall);
    let mut recovered_frames = 0;
    let mut silent_frames = 0;
    let (capture_end, capture_result) = mpsc::channel();
    let (output_end, output_result) = mpsc::channel();
    let capture = capture(
        Box::new(move |pcm| {
            let pairs = pcm.as_chunks::<2>().0;
            if pairs.iter().any(|pair| pair[0] > 0.1 && pair[1] < -0.1) {
                let _ = heard.try_send(());
            }
            if heard_after_stall.is_none() {
                return;
            }
            for pair in pairs {
                let playing = pair[0] < -0.1 && pair[1] > 0.1;
                if recovered_frames == 0 && !playing {
                    continue;
                }
                recovered_frames += 1;
                silent_frames = if playing { 0 } else { silent_frames + 1 };

                let result = if silent_frames > SAMPLE_RATE / 1000 {
                    Err(silent_frames)
                } else if recovered_frames >= SAMPLE_RATE {
                    Ok(())
                } else {
                    continue;
                };
                let _ = heard_after_stall.take().unwrap().try_send(result);
                break;
            }
        }),
        Box::new(move |error| {
            let _ = capture_end.send(error);
        }),
    )
    .unwrap();
    let mut stalled = false;
    let output = output(
        Box::new(move |pcm| {
            if !stalled && stall_requested.try_recv().is_ok() {
                thread::sleep(Duration::from_millis(400));
                stalled = true;
            }
            // Reverse polarity so PCM queued before the stall cannot satisfy the recovery check.
            let left = if stalled { -0.25 } else { 0.25 };
            for pair in pcm.as_chunks_mut::<2>().0 {
                pair.copy_from_slice(&[left, -left]);
            }
        }),
        Box::new(move |error| {
            let _ = output_end.send(error);
        }),
    )
    .unwrap();
    listen.recv_timeout(Duration::from_secs(3)).unwrap();
    stall.send(()).unwrap();
    assert_eq!(
        recovered
            .recv_timeout(Duration::from_secs(5))
            .expect("monitor captures one second of audio after the playback underrun"),
        Ok(()),
        "monitor has a silent gap longer than 1 ms after playback resumes"
    );

    let start = Instant::now();
    command(&["set-default-sink", "rc_audio_other"]);
    assert_eq!(
        capture_result.recv_timeout(Duration::from_secs(2)),
        Ok(AudioError::DeviceChanged)
    );
    assert_eq!(
        output_result.recv_timeout(Duration::from_secs(2)),
        Ok(AudioError::DeviceChanged)
    );
    drop((capture, output));
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
#[ignore = "requires PULSE_SERVER to target a nonexistent private socket"]
fn missing_server_is_retryable() {
    let server = std::env::var("PULSE_SERVER").expect("explicit private PulseAudio socket");
    let socket = server.strip_prefix("unix:/").expect("absolute Unix socket");
    assert!(std::env::var_os("RC_PRIVATE_PULSE_TEST").is_some());
    assert!(!std::path::Path::new("/").join(socket).exists());
    assert!(matches!(
        capture(
            Box::new(|_| panic!("capture callback")),
            Box::new(|_| panic!("capture end"))
        ),
        Err(AudioError::NoDevice)
    ));
    assert!(matches!(
        output(
            Box::new(|_| panic!("output callback")),
            Box::new(|_| panic!("output end"))
        ),
        Err(AudioError::NoDevice)
    ));
}
