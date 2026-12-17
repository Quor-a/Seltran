















#ifndef __CUTILS_CONFIG_UTILS_H
#define __CUTILS_CONFIG_UTILS_H

#ifdef __cplusplus
extern "C" {
#endif
    
typedef struct cnode cnode;


struct cnode
{
    cnode *next;
    cnode *first_child;
    cnode *last_child;
    const char *name;
    const char *value;
};


void config_load(cnode *root, char *data);


void config_load_file(cnode *root, const char *fn);


cnode* config_node(const char *name, const char *value);


cnode* config_find(cnode *root, const char *name);


int config_bool(cnode *root, const char *name, int _default);


const char* config_str(cnode *root, const char *name, const char *_default);


void config_set(cnode *root, const char *name, const char *value);


void config_free(cnode *root);

#ifdef __cplusplus
}
#endif

#endif
