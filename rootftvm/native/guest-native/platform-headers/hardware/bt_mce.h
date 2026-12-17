















#ifndef ANDROID_INCLUDE_BT_MCE_H
#define ANDROID_INCLUDE_BT_MCE_H

__BEGIN_DECLS


typedef struct
{
    int  id;
    int  scn;
    int  msg_types;
    char *p_name;
} btmce_mas_instance_t;


typedef void (*btmce_remote_mas_instances_callback)(bt_status_t status, RawAddress *bd_addr,
                                                    int num_instances, btmce_mas_instance_t *instances);

typedef struct {
    
    size_t      size;
    btmce_remote_mas_instances_callback  remote_mas_instances_cb;
} btmce_callbacks_t;

typedef struct {
    
    size_t size;

    
    bt_status_t (*init)(btmce_callbacks_t *callbacks);

    
    bt_status_t (*get_remote_mas_instances)(RawAddress *bd_addr);
} btmce_interface_t;

__END_DECLS

#endif 
