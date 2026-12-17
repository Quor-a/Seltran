


















#ifndef __LIBS_FILE_MAP_H
#define __LIBS_FILE_MAP_H

#include <sys/types.h>

#include <utils/Compat.h>

#if defined(__MINGW32__)

#if defined(_WIN32)
#include <winsock2.h>
#endif
#include <windows.h>
#endif

namespace android {















class FileMap {
public:
    FileMap(void);

    FileMap(FileMap&& f);
    FileMap& operator=(FileMap&& f);

    







    bool create(const char* origFileName, int fd,
                off64_t offset, size_t length, bool readOnly);

    ~FileMap(void);

    


    const char* getFileName(void) const { return mFileName; }
    
    


    void* getDataPtr(void) const { return mDataPtr; }

    


    size_t getDataLength(void) const { return mDataLength; }

    


    off64_t getDataOffset(void) const { return mDataOffset; }

    



    enum MapAdvice {
        NORMAL, RANDOM, SEQUENTIAL, WILLNEED, DONTNEED
    };

    




    int advise(MapAdvice advice);

protected:

private:
    
    FileMap(const FileMap& src);
    const FileMap& operator=(const FileMap& src);

    char*       mFileName;      
    void*       mBasePtr;       
    size_t      mBaseLength;    
    off64_t     mDataOffset;    
    void*       mDataPtr;       
    size_t      mDataLength;    
#if defined(__MINGW32__)
    HANDLE      mFileHandle;    
    HANDLE      mFileMapping;   
#endif

    static long mPageSize;
};

}; 

#endif 
