















#ifndef ANDROID_INCLUDE_BT_HL_H
#define ANDROID_INCLUDE_BT_HL_H

__BEGIN_DECLS



typedef enum
{
    BTHL_MDEP_ROLE_SOURCE,
    BTHL_MDEP_ROLE_SINK
} bthl_mdep_role_t;

typedef enum {
    BTHL_APP_REG_STATE_REG_SUCCESS,
    BTHL_APP_REG_STATE_REG_FAILED,
    BTHL_APP_REG_STATE_DEREG_SUCCESS,
    BTHL_APP_REG_STATE_DEREG_FAILED
} bthl_app_reg_state_t;

typedef enum
{
    BTHL_CHANNEL_TYPE_RELIABLE,
    BTHL_CHANNEL_TYPE_STREAMING,
    BTHL_CHANNEL_TYPE_ANY
} bthl_channel_type_t;



typedef enum {
    BTHL_CONN_STATE_CONNECTING,
    BTHL_CONN_STATE_CONNECTED,
    BTHL_CONN_STATE_DISCONNECTING,
    BTHL_CONN_STATE_DISCONNECTED,
    BTHL_CONN_STATE_DESTROYED
} bthl_channel_state_t;

typedef struct
{
    bthl_mdep_role_t        mdep_role;
    int                     data_type;
    bthl_channel_type_t     channel_type;
    const char                   *mdep_description; 
} bthl_mdep_cfg_t;

typedef struct
{
    const char      *application_name;
    const char      *provider_name;   
    const char      *srv_name;        
    const char      *srv_desp;        
    int             number_of_mdeps;
    bthl_mdep_cfg_t *mdep_cfg;  
} bthl_reg_param_t;




typedef void (* bthl_app_reg_state_callback)(int app_id, bthl_app_reg_state_t state);





typedef void (* bthl_channel_state_callback)(int app_id, RawAddress *bd_addr, int mdep_cfg_index, int channel_id, bthl_channel_state_t state, int fd);


typedef struct {
    
    size_t      size;
    bthl_app_reg_state_callback     app_reg_state_cb;
    bthl_channel_state_callback     channel_state_cb;
} bthl_callbacks_t;



typedef struct {

    
    size_t          size;

    


    bt_status_t (*init)( bthl_callbacks_t* callbacks );

    
    bt_status_t (*register_application) ( bthl_reg_param_t *p_reg_param, int *app_id);

    
    bt_status_t (*unregister_application) (int app_id);

    
    bt_status_t (*connect_channel)(int app_id, RawAddress *bd_addr, int mdep_cfg_index, int *channel_id);

    
    bt_status_t (*destroy_channel)(int channel_id);

    
    void (*cleanup)(void);

} bthl_interface_t;
__END_DECLS

#endif 


