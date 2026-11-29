use super::super::super::ctx::{xmlSecTransformCtxCreate, xmlSecTransformCtxDestroy};
use super::super::super::{xmlSecTransformDestroy, xmlSecTransformPushBin};
use super::{SinkState, create};

/// A klass's output is held to the operation's allowance as it arrives: the
/// chunk that crosses it is refused and nothing beyond it is kept, rather
/// than the whole output being collected and measured afterwards.
#[test]
fn the_sink_refuses_octets_beyond_its_limit() {
    let mut state = SinkState::new(4);
    // SAFETY: a fresh context and sink, destroyed before the state.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let sink = create(&mut state);
        assert!(!sink.is_null());
        assert_eq!(xmlSecTransformPushBin(sink, b"abc".as_ptr(), 3, 0, ctx), 0);
        assert!(xmlSecTransformPushBin(sink, b"defgh".as_ptr(), 5, 1, ctx) < 0);
        xmlSecTransformDestroy(sink);
        xmlSecTransformCtxDestroy(ctx);
    }
    assert!(state.exceeded);
    assert_eq!(state.bytes, b"abc");
}
