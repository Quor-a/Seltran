#pragma once

#include <vector>
#include <string>

#include <assert.h>
#include <string.h>

class  GLDecoderContextData {
public:
    typedef enum  {
        VERTEX_LOCATION = 0,
        NORMAL_LOCATION = 1,
        COLOR_LOCATION = 2,
        POINTSIZE_LOCATION = 3,
        TEXCOORD0_LOCATION = 4,
        TEXCOORD1_LOCATION = 5,
        TEXCOORD2_LOCATION = 6,
        TEXCOORD3_LOCATION = 7,
        TEXCOORD4_LOCATION = 8,
        TEXCOORD5_LOCATION = 9,
        TEXCOORD6_LOCATION = 10,
        TEXCOORD7_LOCATION = 11,
        MATRIXINDEX_LOCATION = 12,
        WEIGHT_LOCATION = 13,
        LAST_LOCATION = 14
    } PointerDataLocation;

    GLDecoderContextData(int numLocations = kMaxVertexAttributes)
            : mPointerData(),
              mNumLocations(static_cast<unsigned>(numLocations)) {
        mPointerData.resize(mNumLocations);
    }

    void storePointerData(unsigned int loc, void *data, size_t len) {
        if (loc < mNumLocations) {
            std::string& ptrData = mPointerData[loc];
            ptrData.assign(reinterpret_cast<char*>(data), len);
        } else {
        }
    }

    void* pointerData(unsigned int loc) const {
        if (loc < mNumLocations) {
            return const_cast<char*>(mPointerData[loc].c_str());
        } else {
            return nullptr;
        }
    }

private:
    static const int kMaxVertexAttributes = 64;

    std::vector<std::string> mPointerData;
    unsigned mNumLocations = 0;
};
