















#ifndef ANDROID_INCLUDE_BT_PAN_H
#define ANDROID_INCLUDE_BT_PAN_H

__BEGIN_DECLS

#define BTPAN_ROLE_NONE      0
#define BTPAN_ROLE_PANNAP    1
#define BTPAN_ROLE_PANU      2

typedef enum {
    BTPAN_STATE_CONNECTED       = 0,
    BTPAN_STATE_CONNECTING      = 1,
    BTPAN_STATE_DISCONNECTED    = 2,
    BTPAN_STATE_DISCONNECTING   = 3
} btpan_connection_state_t;

typedef enum {
    BTPAN_STATE_ENABLED = 0,
    BTPAN_STATE_DISABLED = 1
} btpan_control_state_t;




typedef void (*btpan_connection_state_callback)(btpan_connection_state_t state, bt_status_t error,
                                                const RawAddress *bd_addr, int local_role, int remote_role);
typedef void (*btpan_control_state_callback)(btpan_control_state_t state, int local_role,
                                            bt_status_t error, const char* ifname);

typedef struct {
    size_t size;
    btpan_control_state_callback control_state_cb;
    btpan_connection_state_callback connection_state_cb;
} btpan_callbacks_t;
typedef struct {
    
    size_t          size;
    


    bt_status_t (*init)(const btpan_callbacks_t* callbacks);
    




    bt_status_t (*enable)(int local_role);
    


    int (*get_local_role)(void);
    



    bt_status_t (*connect)(const RawAddress *bd_addr, int local_role, int remote_role);
    


    bt_status_t (*disconnect)(const RawAddress *bd_addr);

    


    void (*cleanup)(void);

} btpan_interface_t;

__END_DECLS

#endif 
