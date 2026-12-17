



















#ifndef __HASHMAP_H
#define __HASHMAP_H

#include <stdbool.h>
#include <stdlib.h>

#ifdef __cplusplus
extern "C" {
#endif


typedef struct Hashmap Hashmap;








Hashmap* hashmapCreate(size_t initialCapacity,
        int (*hash)(void* key), bool (*equals)(void* keyA, void* keyB));




void hashmapFree(Hashmap* map);





int hashmapHash(void* key, size_t keySize);








void* hashmapPut(Hashmap* map, void* key, void* value);





void* hashmapGet(Hashmap* map, void* key);




bool hashmapContainsKey(Hashmap* map, void* key);








void* hashmapMemoize(Hashmap* map, void* key, 
        void* (*initialValue)(void* key, void* context), void* context);





void* hashmapRemove(Hashmap* map, void* key);




size_t hashmapSize(Hashmap* map);





void hashmapForEach(Hashmap* map, 
        bool (*callback)(void* key, void* value, void* context),
        void* context);








void hashmapLock(Hashmap* map);




void hashmapUnlock(Hashmap* map);








int hashmapIntHash(void* key);




bool hashmapIntEquals(void* keyA, void* keyB);








size_t hashmapCurrentCapacity(Hashmap* map);




size_t hashmapCountCollisions(Hashmap* map);

#ifdef __cplusplus
}
#endif

#endif  
