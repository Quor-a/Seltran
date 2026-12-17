
#pragma once

#include <string>
#include <vector>

std::string replace_with(const std::string& rm,
                         const std::string& rep,
                         const std::string& str);

std::string remove_in_out(const std::string& src,
                          const std::string& in,
                          const std::string& out,
                          bool* err);

std::vector<std::string> isolate_in_out(
                          const std::string& src,
                          const std::string& in,
                          const std::string& out,
                          bool* err);

std::vector<std::string> split(const std::string& delim,
                               const std::string& src);

size_t multi_find(const std::string& src,
                  const std::vector<std::string>& to_find);

