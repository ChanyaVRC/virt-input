#ifndef VIRT_INPUT_H
#define VIRT_INPUT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32) && defined(VIRT_INPUT_CAPI_DLL_IMPORT)
#define VIRT_INPUT_API __declspec(dllimport)
#else
#define VIRT_INPUT_API
#endif

/* Status / error return codes */
#define VIRT_INPUT_OK 0
#define VIRT_INPUT_ERR_NULL_ARG (-1)
#define VIRT_INPUT_ERR_INVALID_UTF8 (-2)
#define VIRT_INPUT_ERR_INVALID_ARG (-3)
#define VIRT_INPUT_ERR_RUNTIME (-4)
#define VIRT_INPUT_ERR_PANIC (-5)

/* Guard policies (VirtInputAttachOptions.guard_policy) */
#define VIRT_INPUT_POLICY_STRICT 0u
#define VIRT_INPUT_POLICY_TARGET_ONLY 1u
#define VIRT_INPUT_POLICY_DISABLED 2u

/* Timing profiles (VirtInputAttachOptions.timing_profile) */
#define VIRT_INPUT_TIMING_GAME_FRAME_DEFAULT 0u
#define VIRT_INPUT_TIMING_DESKTOP_UI 1u
#define VIRT_INPUT_TIMING_INSTANT 2u

/* Coordinate spaces (VirtInputAttachOptions.coord_space) */
#define VIRT_INPUT_COORD_SCREEN 0u
#define VIRT_INPUT_COORD_CLIENT 1u
#define VIRT_INPUT_COORD_NORMALIZED 2u

/* Mouse buttons */
#define VIRT_INPUT_BTN_LEFT 0u
#define VIRT_INPUT_BTN_RIGHT 1u
#define VIRT_INPUT_BTN_MIDDLE 2u
#define VIRT_INPUT_BTN_X1 3u
#define VIRT_INPUT_BTN_X2 4u

/* XInput gamepad button masks (VirtInputGamepadState.buttons) */
#define VIRT_INPUT_GAMEPAD_DPAD_UP 0x0001u
#define VIRT_INPUT_GAMEPAD_DPAD_DOWN 0x0002u
#define VIRT_INPUT_GAMEPAD_DPAD_LEFT 0x0004u
#define VIRT_INPUT_GAMEPAD_DPAD_RIGHT 0x0008u
#define VIRT_INPUT_GAMEPAD_START 0x0010u
#define VIRT_INPUT_GAMEPAD_BACK 0x0020u
#define VIRT_INPUT_GAMEPAD_LEFT_THUMB 0x0040u
#define VIRT_INPUT_GAMEPAD_RIGHT_THUMB 0x0080u
#define VIRT_INPUT_GAMEPAD_LEFT_SHOULDER 0x0100u
#define VIRT_INPUT_GAMEPAD_RIGHT_SHOULDER 0x0200u
#define VIRT_INPUT_GAMEPAD_GUIDE 0x0400u
#define VIRT_INPUT_GAMEPAD_A 0x1000u
#define VIRT_INPUT_GAMEPAD_B 0x2000u
#define VIRT_INPUT_GAMEPAD_X 0x4000u
#define VIRT_INPUT_GAMEPAD_Y 0x8000u

/* Sentinel for NUL-terminated UTF-8 strings in virt_input_send_text_utf8 */
#define VIRT_INPUT_NUL_TERMINATED ((size_t)-1)

/* Opaque session handle */
typedef struct VirtInputHandle VirtInputHandle;

typedef struct VirtInputAttachOptions {
    uint32_t struct_size;
    uint32_t pid;
    uint64_t hwnd;
    const char *dll_path_utf8;
    uint32_t guard_policy;
    uint32_t timing_profile;
    uint32_t coord_space;
    uint8_t spoof_window_visibility;
    uint8_t route_child_windows;
    uint8_t _reserved[2];
} VirtInputAttachOptions;

typedef struct VirtInputCStatus {
    uint32_t struct_size;
    uint8_t attached;
    uint8_t active;
    uint8_t wndproc_subclassed;
    uint8_t _pad0;
    uint32_t pid;
    uint32_t dll_arch_bits;
    uint64_t hwnd;
    uint32_t hooks_installed_mask;
    uint32_t _pad1;
    uint64_t events_sent;
    uint64_t dll_events_processed;
    uint64_t host_generation;
    uint64_t dll_generation;
} VirtInputCStatus;

typedef struct VirtInputGamepadState {
    uint16_t buttons;
    uint8_t left_trigger;
    uint8_t right_trigger;
    int16_t thumb_lx;
    int16_t thumb_ly;
    int16_t thumb_rx;
    int16_t thumb_ry;
} VirtInputGamepadState;

typedef struct VirtInputGamepadVibration {
    uint16_t left_motor_speed;
    uint16_t right_motor_speed;
    uint32_t seq;
} VirtInputGamepadVibration;

/* Returns a default-initialized attach options struct with struct_size populated. */
VIRT_INPUT_API VirtInputAttachOptions virt_input_default_attach_options(
    uint32_t pid,
    uint64_t hwnd);

/* Copies the calling thread's last error message (UTF-8, NUL-terminated) into buf.
 * Returns the full byte length of the error string (excluding NUL terminator).
 * Pass buf=NULL or buf_len=0 to query the required length. */
VIRT_INPUT_API size_t virt_input_last_error(char *buf, size_t buf_len);

/* Attaches to the target process/window and writes an opaque handle to *out_handle. */
VIRT_INPUT_API int32_t virt_input_attach(
    const VirtInputAttachOptions *opts,
    VirtInputHandle **out_handle);

/* Cleanly detaches and frees the session handle. Passing NULL is a safe no-op returning OK. */
VIRT_INPUT_API int32_t virt_input_detach(VirtInputHandle *handle);

/* Reads live status telemetry. Caller must set out_status->struct_size = sizeof(VirtInputCStatus). */
VIRT_INPUT_API int32_t virt_input_get_status(
    VirtInputHandle *handle,
    VirtInputCStatus *out_status);

VIRT_INPUT_API int32_t virt_input_send_mouse_move(
    VirtInputHandle *handle,
    int32_t x,
    int32_t y,
    int32_t buttons_mask);

VIRT_INPUT_API int32_t virt_input_send_mouse_button(
    VirtInputHandle *handle,
    int32_t x,
    int32_t y,
    uint32_t button,
    uint8_t down);

VIRT_INPUT_API int32_t virt_input_send_mouse_click(
    VirtInputHandle *handle,
    int32_t x,
    int32_t y,
    uint32_t button);

VIRT_INPUT_API int32_t virt_input_send_mouse_double_click(
    VirtInputHandle *handle,
    int32_t x,
    int32_t y,
    uint32_t button);

VIRT_INPUT_API int32_t virt_input_send_mouse_drag(
    VirtInputHandle *handle,
    int32_t x0,
    int32_t y0,
    int32_t x1,
    int32_t y1,
    uint32_t button);

VIRT_INPUT_API int32_t virt_input_send_mouse_relative(
    VirtInputHandle *handle,
    int32_t dx,
    int32_t dy);

VIRT_INPUT_API int32_t virt_input_send_wheel(
    VirtInputHandle *handle,
    int32_t delta);

VIRT_INPUT_API int32_t virt_input_send_hwheel(
    VirtInputHandle *handle,
    int32_t delta);

VIRT_INPUT_API int32_t virt_input_send_key(
    VirtInputHandle *handle,
    uint32_t vk,
    uint8_t down);

VIRT_INPUT_API int32_t virt_input_send_sys_key(
    VirtInputHandle *handle,
    uint32_t vk,
    uint8_t down);

/* Sends UTF-8 Unicode text (supports Japanese / emoji / surrogate pairs).
 * Pass text_len = VIRT_INPUT_NUL_TERMINATED to treat text_utf8 as NUL-terminated. */
VIRT_INPUT_API int32_t virt_input_send_text_utf8(
    VirtInputHandle *handle,
    const char *text_utf8,
    size_t text_len);

VIRT_INPUT_API int32_t virt_input_set_gamepad_connected(
    VirtInputHandle *handle,
    uint32_t user_index,
    uint8_t connected);

VIRT_INPUT_API int32_t virt_input_set_gamepad_state(
    VirtInputHandle *handle,
    uint32_t user_index,
    const VirtInputGamepadState *state);

VIRT_INPUT_API int32_t virt_input_reset_gamepad(
    VirtInputHandle *handle,
    uint32_t user_index);

VIRT_INPUT_API int32_t virt_input_get_gamepad_vibration(
    VirtInputHandle *handle,
    uint32_t user_index,
    VirtInputGamepadVibration *out_vib);

VIRT_INPUT_API int32_t virt_input_retarget_hwnd(
    VirtInputHandle *handle,
    uint64_t new_hwnd);

VIRT_INPUT_API int32_t virt_input_release_all(VirtInputHandle *handle);

#ifdef __cplusplus
}
#endif

#endif /* VIRT_INPUT_H */
