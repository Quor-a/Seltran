
#ifndef SELTRAN_COMMON_SHARED_LIBRARY_H
#define SELTRAN_COMMON_SHARED_LIBRARY_H

#include <stddef.h>
#include <memory>
#include <string>
#include <unordered_map>

#ifdef _WIN32
#include <windows.h>
#endif

namespace seltran {

class SharedLibrary {
private:
    struct Deleter {
        void operator()(SharedLibrary* lib) const { delete lib; }
    };

public:
    typedef std::unordered_map<
            std::string,
            std::unique_ptr<SharedLibrary, SharedLibrary::Deleter>>
            LibraryMap;

    static SharedLibrary* open(const char* libraryName);

    static SharedLibrary* open(const char* libraryName,
                               char* error,
                               size_t errorSize);

    typedef void (*FunctionPtr)(void);

    FunctionPtr findSymbol(const char* symbolName) const;

private:

    static LibraryMap s_libraryMap;

    static SharedLibrary* do_open(const char* libraryName,
                               char* error,
                               size_t errorSize);
#ifdef _WIN32
    typedef HMODULE HandleType;
#else
    typedef void* HandleType;
#endif

    SharedLibrary(HandleType);

    ~SharedLibrary();

    HandleType mLib;
};

#if defined(__x86_64__)
#  define SELTRAN_LIBNAME(name) "lib64" name
#elif defined(__i386__)
#  define SELTRAN_LIBNAME(name) "lib" name
#else
#endif

}  

#endif  
