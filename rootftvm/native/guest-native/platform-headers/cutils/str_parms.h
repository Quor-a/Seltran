















#ifndef __CUTILS_STR_PARMS_H
#define __CUTILS_STR_PARMS_H

#include <stdint.h>
#include <sys/cdefs.h>

__BEGIN_DECLS

struct str_parms;

struct str_parms *str_parms_create(void);
struct str_parms *str_parms_create_str(const char *_string);
void str_parms_destroy(struct str_parms *str_parms);

void str_parms_del(struct str_parms *str_parms, const char *key);

int str_parms_add_str(struct str_parms *str_parms, const char *key,
                      const char *value);
int str_parms_add_int(struct str_parms *str_parms, const char *key, int value);

int str_parms_add_float(struct str_parms *str_parms, const char *key,
                        float value);


int str_parms_has_key(struct str_parms *str_parms, const char *key);




int str_parms_get_str(struct str_parms *str_parms, const char *key,
                      char *out_val, int len);
int str_parms_get_int(struct str_parms *str_parms, const char *key,
                      int *out_val);
int str_parms_get_float(struct str_parms *str_parms, const char *key,
                        float *out_val);

char *str_parms_to_str(struct str_parms *str_parms);


void str_parms_dump(struct str_parms *str_parms);

__END_DECLS

#endif 
