#pragma once

#include <stdbool.h>

typedef struct {
    const char *name;
    int width;
    int height;
    int display_mosi;
    int display_sclk;
    int display_cs;
    int display_dc;
    int display_rst;
    int display_backlight;
    int button_up;
    int button_down;
    int button_left;
    int button_right;
    int button_ok;
    int button_back;
    int i2c_sda;
    int i2c_scl;
    int battery_adc;
    float battery_divider;
    bool has_touch;
} sentinel_board_t;

const sentinel_board_t *sentinel_board_get(void);
