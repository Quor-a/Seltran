#pragma once
#include "Rect.h"
#include <string>
#include <stdint.h>
class Renderable {
public:
    Renderable(const std::string& name, const uint32_t& buffer, float alpha,
               const Rect& screen_position, const Rect& crop = Rect());
    ~Renderable();
    std::string name() const;
    uint32_t buffer() const;
    float alpha() const;
    Rect screen_position() const;
    Rect crop() const;
    void set_screen_position(const Rect& p);
private:
    std::string m_name;
    uint32_t m_buffer;
    float m_alpha;
    Rect m_screen_position;
    Rect m_crop;
};
