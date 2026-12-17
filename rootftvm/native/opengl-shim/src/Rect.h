#pragma once
#include <stdint.h>
struct Rect {
    int32_t l = 0, t = 0, r = 0, b = 0;
    Rect() = default;
    Rect(int32_t left, int32_t top, int32_t right, int32_t bottom)
        : l(left), t(top), r(right), b(bottom) {}
    Rect(int32_t width, int32_t height) : l(0), t(0), r(width), b(height) {}
    int32_t width() const { return r - l; }
    int32_t height() const { return b - t; }
    int32_t left() const { return l; }
    int32_t top() const { return t; }
    int32_t right() const { return r; }
    int32_t bottom() const { return b; }
    bool valid() const { return width() >= 0 && height() >= 0; }
};
