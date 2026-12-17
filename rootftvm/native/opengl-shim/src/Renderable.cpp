#include "Renderable.h"
Renderable::Renderable(const std::string& name, const uint32_t& buffer, float alpha,
                       const Rect& screen_position, const Rect& crop)
    : m_name(name), m_buffer(buffer), m_alpha(alpha),
      m_screen_position(screen_position), m_crop(crop) {}
Renderable::~Renderable() {}
std::string Renderable::name() const { return m_name; }
uint32_t Renderable::buffer() const { return m_buffer; }
float Renderable::alpha() const { return m_alpha; }
Rect Renderable::screen_position() const { return m_screen_position; }
Rect Renderable::crop() const { return m_crop; }
void Renderable::set_screen_position(const Rect& p) { m_screen_position = p; }
