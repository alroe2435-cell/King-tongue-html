#include <cstdint>

// Recovered from the original ARM64 IL2CPP method:
// Player.AllowLastPunch() -> allowLastPunch = true.
// The native Ghidra output writes byte offset 0xB8; the recovered C# field
// name independently identifies that byte as allowLastPunch.
// The caller must pass a byte-for-byte object mirror, never a raw Android pointer.
extern "C" __attribute__((used)) int kt_player_allow_last_punch(
    std::uint8_t* player_object,
    std::uint32_t object_size
) {
    constexpr std::uint32_t kAllowLastPunchOffset = 0xB8;
    if (player_object == nullptr || object_size <= kAllowLastPunchOffset) {
        return 0;
    }
    player_object[kAllowLastPunchOffset] = 1;
    return 1;
}

// Recovered from Camera2D.SetOrthoSize(float size):
// cam.orthographicSize = size / aspectRatio.
// The Unity camera property assignment remains the responsibility of the host.
extern "C" __attribute__((used)) float kt_camera2d_orthographic_size(
    float logical_size,
    float aspect_ratio
) {
    return logical_size / aspect_ratio;
}
