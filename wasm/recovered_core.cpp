// Evidence-gated portable primitives recovered from the original Android IL2CPP.
// These functions operate on byte-for-byte mirrors of verified Player fields;
// they never dereference Android pointers or call Unity APIs.

extern "C" __attribute__((used)) int kt_player_allow_last_punch(
    unsigned char* player_object,
    unsigned int object_size
) {
    constexpr unsigned int kAllowLastPunchOffset = 0xB8;
    if (player_object == nullptr || object_size <= kAllowLastPunchOffset) {
        return 0;
    }
    player_object[kAllowLastPunchOffset] = 1;
    return 1;
}

extern "C" __attribute__((used)) int kt_player_get_interactivity(
    const unsigned char* player_object,
    unsigned int object_size
) {
    constexpr unsigned int kInteractivityOffset = 0x72;
    if (player_object == nullptr || object_size <= kInteractivityOffset) {
        return -1;
    }
    return player_object[kInteractivityOffset] != 0 ? 1 : 0;
}

extern "C" __attribute__((used)) int kt_player_is_dead(
    const unsigned char* player_object,
    unsigned int object_size
) {
    constexpr unsigned int kDeadOffset = 0x88;
    if (player_object == nullptr || object_size <= kDeadOffset) {
        return -1;
    }
    return player_object[kDeadOffset] != 0 ? 1 : 0;
}

extern "C" __attribute__((used)) int kt_player_start_move(
    unsigned char* player_object,
    unsigned int object_size
) {
    constexpr unsigned int kMoveOffset = 0x70;
    if (player_object == nullptr || object_size <= kMoveOffset) {
        return 0;
    }
    player_object[kMoveOffset] = 1;
    return 1;
}

extern "C" __attribute__((used)) int kt_player_update_interactivity(
    unsigned char* player_object,
    unsigned int object_size,
    int value
) {
    constexpr unsigned int kInteractivityOffset = 0x72;
    if (player_object == nullptr || object_size <= kInteractivityOffset) {
        return 0;
    }
    player_object[kInteractivityOffset] = (value & 1) != 0 ? 1 : 0;
    return 1;
}

extern "C" __attribute__((used)) int kt_player_end_punch(
    unsigned char* player_object,
    unsigned int object_size
) {
    constexpr unsigned int kPunchingOffset = 0x30;
    if (player_object == nullptr || object_size <= kPunchingOffset) {
        return 0;
    }
    player_object[kPunchingOffset] = 0;
    return 1;
}

extern "C" __attribute__((used)) int kt_player_end_ball(
    unsigned char* player_object,
    unsigned int object_size
) {
    constexpr unsigned int kBallOffset = 0xB9;
    if (player_object == nullptr || object_size <= kBallOffset) {
        return 0;
    }
    player_object[kBallOffset] = 0;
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
