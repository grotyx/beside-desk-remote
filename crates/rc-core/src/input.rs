use crate::{DisplayId, DisplayInfo, InputError};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MouseButton {
    Left = 1,
    Right = 2,
    Middle = 3,
    Back = 4,
    Forward = 5,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputEvent {
    PointerAbs { display: DisplayId, x: u16, y: u16 }, // display 위 정규화 좌표 0..=65535
    Button { button: MouseButton, down: bool },
    Scroll { dx: i32, dy: i32 },    // 120 = 1 notch
    Key { usage: u16, down: bool }, // USB HID Keyboard page(0x07) usage
    Text(String),                   // IME 확정 문자열, ≤ 1 KiB
    ReleaseAll,
}

/// Last observed host input change. Capture backends also report the sampled cursor position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PointerActivity {
    pub serial: u64,
    pub at: Option<crate::DropPoint>,
}

pub trait InputInjector: Send {
    /// OS input event counter or timestamp, where available.
    fn activity_stamp(&self) -> Option<u64> {
        None
    }

    fn supports_guarded_drop(&self) -> bool {
        false
    }
    fn cancel_drop(&mut self, _target: u64, _activity: PointerActivity) {}
    fn drop_target(&mut self, _at: crate::DropPoint) -> Option<u64> {
        None
    }
    fn click_drop(
        &mut self,
        _at: crate::DropPoint,
        _target: u64,
        _activity: PointerActivity,
    ) -> bool {
        false
    }
    fn paste_drop(&mut self, _target: u64, _activity: PointerActivity) -> bool {
        false
    }

    fn set_layout(&mut self, displays: &[DisplayInfo]) -> Result<(), InputError>;
    fn inject(&mut self, ev: &InputEvent) -> Result<(), InputError>;
    /// 이 injector 가 누른 모든 key/button 을 뗀다. 끊김·권한 철회·세션 종료 시 반드시 호출된다.
    fn release_all(&mut self) -> Result<(), InputError>;
}
