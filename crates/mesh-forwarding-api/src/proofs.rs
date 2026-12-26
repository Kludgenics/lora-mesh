use crate::{abi, Context, Event, Ingress};

#[kani::proof]
#[kani::solver(kissat)]
#[kani::unwind(16)]
fn invocation_roundtrip() {
    let context = Context {
        now_ms: kani::any(),
        random: kani::any(),
        ingress: match kani::any::<u8>() % 3 {
            0 => Ingress::Radio,
            1 => Ingress::Mqtt,
            _ => Ingress::Local,
        },
    };
    let payload: [u8; 2] = kani::any();
    let event = match kani::any::<u8>() % 4 {
        0 => Event::Receive(&payload),
        1 => Event::Submit(&payload),
        2 => Event::Poll,
        _ => Event::Reset,
    };
    let invocation = abi::Invocation { context, event };
    let mut bytes = [0; abi::HEADER_BYTES + 2];
    let len = invocation.encode(&mut bytes);
    assert!(len.is_ok());
    if let Ok(len) = len {
        assert_eq!(
            abi::Invocation::decode(&bytes[..len as usize]),
            Ok(invocation)
        );
    }
}

#[kani::proof]
#[kani::solver(kissat)]
fn native_outbox_rejection_preserves_state() {
    use crate::host::{HostTransaction, ReadResult, StagedEffect, StateKey};
    use crate::native::{Error, NativeHost, NativeWorkspace};
    let mut host = NativeHost::<1, 4, 1>::new();
    let mut workspace = NativeWorkspace::<1, 4, 1>::new();
    let mut first = host.begin(&mut workspace);
    assert!(first.stage(StagedEffect::CancelTimer { token: 1 }).is_ok());
    assert!(first.commit().is_ok());
    let mut second = host.begin(&mut workspace);
    let key = StateKey { table: 1, index: 1 };
    let value: [u8; 4] = kani::any();
    assert!(second.write(key, &value).is_ok());
    assert!(second.stage(StagedEffect::CancelTimer { token: 2 }).is_ok());
    assert_eq!(second.commit(), Err(Error::EffectFull));
    let mut check = host.begin(&mut workspace);
    let mut output = [0u8; 4];
    assert_eq!(check.read(key, &mut output), Ok(ReadResult::Missing));
}

#[kani::proof]
#[kani::solver(kissat)]
fn cloned_checkpoint_restores_state_and_outbox() {
    use crate::host::{HostTransaction, ReadResult, StagedEffect, StateKey};
    use crate::native::{EffectKind, NativeHost, NativeWorkspace};
    let key = StateKey { table: 1, index: 0 };
    let value: [u8; 2] = kani::any();
    let mut host = NativeHost::<1, 2, 2>::new();
    let mut workspace = NativeWorkspace::<1, 2, 2>::new();
    let mut initial = host.begin(&mut workspace);
    assert!(initial.write(key, &value).is_ok());
    assert!(initial
        .stage(StagedEffect::CancelTimer { token: 7 })
        .is_ok());
    assert!(initial.commit().is_ok());
    let checkpoint = host.clone();
    host.pop_effect();
    let mut update = host.begin(&mut workspace);
    assert!(update.delete(key).is_ok());
    assert!(update.commit().is_ok());
    host = checkpoint;
    assert!(matches!(
        host.peek_effect().map(|effect| effect.kind()),
        Some(EffectKind::CancelTimer { token: 7 })
    ));
    let mut read = host.begin(&mut workspace);
    let mut restored = [0; 2];
    assert_eq!(
        read.read(key, &mut restored),
        Ok(ReadResult::Value { len: 2 })
    );
    assert_eq!(restored, value);
}
