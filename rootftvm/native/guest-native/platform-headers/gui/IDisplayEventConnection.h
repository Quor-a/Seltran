















#pragma once

#include <binder/IInterface.h>
#include <binder/SafeInterface.h>

#include <utils/Errors.h>

#include <cstdint>

namespace android {

namespace gui {
class BitTube;
} 

class IDisplayEventConnection : public IInterface {
public:
    DECLARE_META_INTERFACE(DisplayEventConnection)

    




    virtual status_t stealReceiveChannel(gui::BitTube* outChannel) = 0;

    




    virtual status_t setVsyncRate(uint32_t count) = 0;

    


    virtual void requestNextVsync() = 0; 
};

class BnDisplayEventConnection : public SafeBnInterface<IDisplayEventConnection> {
public:
    BnDisplayEventConnection()
          : SafeBnInterface<IDisplayEventConnection>("BnDisplayEventConnection") {}

    status_t onTransact(uint32_t code, const Parcel& data, Parcel* reply,
                        uint32_t flags = 0) override;
};

} 
