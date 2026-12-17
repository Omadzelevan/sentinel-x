#include "board_profile.h"

#if defined(CONFIG_SENTINEL_BOARD_NONE)
static const sentinel_board_t NONE_PROFILE = {
    .name = "none",
    .width = 0,
    .height = 0,
    .display_mosi = -1,
    .display_sclk = -1,
    .display_cs = -1,
    .display_dc = -1,
    .display_rst = -1,
    .display_backlight = -1,
    .button_up = -1,
    .button_down = -1,
    .button_left = -1,
    .button_right = -1,
    .button_ok = -1,
    .button_back = -1,
    .i2c_sda = -1,
    .i2c_scl = -1,
    .battery_adc = -1,
    .battery_divider = 0.0f,
    .has_touch = false,
};
#else
#error "No SENTINEL X board profile is selected"
#endif

const sentinel_board_t *sentinel_board_get(void)
{
#if defined(CONFIG_SENTINEL_BOARD_NONE)
    return &NONE_PROFILE;
#else
    return NULL;
#endif
}
