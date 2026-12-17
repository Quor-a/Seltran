















#ifndef ANDROID_GUI_VIEW_SURFACE_H
#define ANDROID_GUI_VIEW_SURFACE_H

#include <utils/Errors.h>
#include <utils/StrongPointer.h>
#include <utils/String16.h>

#include <binder/Parcelable.h>

namespace android {

class IGraphicBufferProducer;

namespace view {










class Surface : public Parcelable {
  public:

    String16 name;
    sp<IGraphicBufferProducer> graphicBufferProducer;

    virtual status_t writeToParcel(Parcel* parcel) const override;
    virtual status_t readFromParcel(const Parcel* parcel) override;

    
    
    
    status_t writeToParcel(Parcel* parcel, bool nameAlreadyWritten) const;

    
    
    
    status_t readFromParcel(const Parcel* parcel, bool nameAlreadyRead);

  private:

    static String16 readMaybeEmptyString16(const Parcel* parcel);
};

} 
} 

#endif  
