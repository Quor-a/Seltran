
#include "core/common/stringparsing.h"

#include <algorithm>

std::string replace_with(const std::string& rm,
                         const std::string& rep,
                         const std::string& str) {
    std::string res;
    size_t p = 0;
    while (p < str.size()) {
        size_t match_pos = str.find(rm,  p);
        if (match_pos != std::string::npos) {
            res.append(str.substr(p, match_pos - p));
            res.append(rep);
            p = match_pos + rm.size();
        } else {
            res.append(str.substr(p, str.size() - p));
            p = str.size();
        }
    }
    return res;
}

std::string remove_in_out(const std::string& src,
                          const std::string& in,
                          const std::string& out,
                          bool* err) {
    std::string res;
    size_t p = 0;

    while (p < src.size()) {
        bool found_match = false;
        size_t in_pos = src.find(in, p);
        size_t out_pos;
        if (in_pos != std::string::npos) {
            out_pos = src.find(out, in_pos + in.size());
            if (out_pos != std::string::npos) {
                found_match = true;
            } else {
                *err = true;
                return src;
            }
        } else {
            out_pos = src.find(out, p);
            if (out_pos != std::string::npos) {
                *err = true;
                return src;
            }
        }

        if (found_match) {
            res.append(src.substr(p, in_pos - p));
            p = out_pos + out.size();
        } else {
            res.append(src.substr(p, src.size() - p));
            p = src.size();
        }
    }

    return res;
}

std::vector<std::string> isolate_in_out(
                          const std::string& src,
                          const std::string& in,
                          const std::string& out,
                          bool* err) {
    std::vector<std::string> err_res;
    std::vector<std::string> res;
    size_t p = 0;

    while (p < src.size()) {
        bool found_match = false;
        size_t in_pos = src.find(in, p);
        size_t out_pos;
        if (in_pos != std::string::npos) {
            out_pos = src.find(out, in_pos + in.size());
            if (out_pos != std::string::npos) {
                found_match = true;
                res.push_back(src.substr(in_pos + in.size(), out_pos - in_pos - in.size()));
            } else {
                *err = true;
                return err_res;
            }
        } else {
            out_pos = src.find(out, p);
            if (out_pos != std::string::npos) {
                *err = true;
                return err_res;
            }
        }

        if (found_match) {
            p = out_pos + out.size();
        } else {
            p = src.size();
        }
    }

    return res;
}

std::vector<std::string> split(const std::string& delim,
                               const std::string& src) {
    std::vector<std::string> res;
    const size_t notfound = std::string::npos;
    size_t delim_size = delim.size();
    size_t p = 0;
    size_t delim_loc = src.size();

    while (p < src.size()) {
        delim_loc = src.find(delim, p);
        if (delim_loc != notfound) {
            res.push_back(src.substr(p, delim_loc - p));
            p = delim_loc + delim_size;
            delim_loc = p;
        } else {
            res.push_back(src.substr(p, src.size() - p));
            p = src.size();
        }
    }

    return res;
}

size_t multi_find(const std::string& src,
                  const std::vector<std::string>& to_find) {

    size_t res = std::string::npos;
    for (size_t i = 0; i < to_find.size(); i++) {
        size_t p = src.find(to_find[i]);
        if (p != std::string::npos) {
            res = p;
        }
    }
    return res;
}
