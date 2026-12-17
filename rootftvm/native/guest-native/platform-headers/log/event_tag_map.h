















#ifndef _LIBS_CUTILS_EVENTTAGMAP_H
#define _LIBS_CUTILS_EVENTTAGMAP_H

#ifdef __cplusplus
extern "C" {
#endif

#define EVENT_TAG_MAP_FILE "/system/etc/event-log-tags"

struct EventTagMap;
typedef struct EventTagMap EventTagMap;






EventTagMap* android_openEventTagMap(const char* fileName);




void android_closeEventTagMap(EventTagMap* map);




const char* android_lookupEventTag(const EventTagMap* map, unsigned int tag)
    __attribute__((
        deprecated("use android_lookupEventTag_len() instead to minimize "
                   "MAP_PRIVATE copy-on-write memory impact")));





const char* android_lookupEventTag_len(const EventTagMap* map, size_t* len,
                                       unsigned int tag);





const char* android_lookupEventFormat_len(const EventTagMap* map, size_t* len,
                                          unsigned int tag);




int android_lookupEventTagNum(EventTagMap* map, const char* tagname,
                              const char* format, int prio);

#ifdef __cplusplus
}
#endif

#endif 
