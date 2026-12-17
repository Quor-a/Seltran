















#ifndef ANDROID_INCLUDE_BT_HH_H
#define ANDROID_INCLUDE_BT_HH_H

#include <stdint.h>

__BEGIN_DECLS

#define BTHH_MAX_DSC_LEN   884


typedef enum
{
    BTHH_CONN_STATE_CONNECTED              = 0,
    BTHH_CONN_STATE_CONNECTING,
    BTHH_CONN_STATE_DISCONNECTED,
    BTHH_CONN_STATE_DISCONNECTING,
    BTHH_CONN_STATE_FAILED_MOUSE_FROM_HOST,
    BTHH_CONN_STATE_FAILED_KBD_FROM_HOST,
    BTHH_CONN_STATE_FAILED_TOO_MANY_DEVICES,
    BTHH_CONN_STATE_FAILED_NO_BTHID_DRIVER,
    BTHH_CONN_STATE_FAILED_GENERIC,
    BTHH_CONN_STATE_UNKNOWN
} bthh_connection_state_t;

typedef enum
{
    BTHH_OK                = 0,
    BTHH_HS_HID_NOT_READY,        
    BTHH_HS_INVALID_RPT_ID,       
    BTHH_HS_TRANS_NOT_SPT,        
    BTHH_HS_INVALID_PARAM,        
    BTHH_HS_ERROR,                
    BTHH_ERR,                     
    BTHH_ERR_SDP,                 
    BTHH_ERR_PROTO,               

    BTHH_ERR_DB_FULL,             
    BTHH_ERR_TOD_UNSPT,           
    BTHH_ERR_NO_RES,              
    BTHH_ERR_AUTH_FAILED,         
    BTHH_ERR_HDL
}bthh_status_t;


typedef enum {
    BTHH_REPORT_MODE       = 0x00,
    BTHH_BOOT_MODE         = 0x01,
    BTHH_UNSUPPORTED_MODE  = 0xff
}bthh_protocol_mode_t;


typedef enum {
    BTHH_INPUT_REPORT      = 1,
    BTHH_OUTPUT_REPORT,
    BTHH_FEATURE_REPORT
}bthh_report_type_t;

typedef struct
{
    int         attr_mask;
    uint8_t     sub_class;
    uint8_t     app_id;
    int         vendor_id;
    int         product_id;
    int         version;
    uint8_t     ctry_code;
    int         dl_len;
    uint8_t     dsc_list[BTHH_MAX_DSC_LEN];
} bthh_hid_info_t;




typedef void (* bthh_connection_state_callback)(RawAddress *bd_addr, bthh_connection_state_t state);




typedef void (* bthh_virtual_unplug_callback)(RawAddress *bd_addr, bthh_status_t hh_status);




typedef void (* bthh_hid_info_callback)(RawAddress *bd_addr, bthh_hid_info_t hid_info);




typedef void (* bthh_protocol_mode_callback)(RawAddress *bd_addr, bthh_status_t hh_status, bthh_protocol_mode_t mode);



typedef void (* bthh_idle_time_callback)(RawAddress *bd_addr, bthh_status_t hh_status, int idle_rate);





typedef void (* bthh_get_report_callback)(RawAddress *bd_addr, bthh_status_t hh_status, uint8_t* rpt_data, int rpt_size);




typedef void (* bthh_handshake_callback)(RawAddress *bd_addr, bthh_status_t hh_status);



typedef struct {
    
    size_t      size;
    bthh_connection_state_callback  connection_state_cb;
    bthh_hid_info_callback          hid_info_cb;
    bthh_protocol_mode_callback     protocol_mode_cb;
    bthh_idle_time_callback         idle_time_cb;
    bthh_get_report_callback        get_report_cb;
    bthh_virtual_unplug_callback    virtual_unplug_cb;
    bthh_handshake_callback         handshake_cb;

} bthh_callbacks_t;




typedef struct {

    
    size_t          size;

    


    bt_status_t (*init)( bthh_callbacks_t* callbacks );

    
    bt_status_t (*connect)( RawAddress *bd_addr);

    
    bt_status_t (*disconnect)(RawAddress *bd_addr, bool reconnect_allowed);

    
    bt_status_t (*virtual_unplug)(RawAddress *bd_addr);

    
    bt_status_t (*set_info)(RawAddress *bd_addr, bthh_hid_info_t hid_info );

    
    bt_status_t (*get_protocol) (RawAddress *bd_addr, bthh_protocol_mode_t protocolMode);

    
    bt_status_t (*set_protocol)(RawAddress *bd_addr, bthh_protocol_mode_t protocolMode);

    
    bt_status_t (*get_idle_time)(RawAddress *bd_addr);

    
    bt_status_t (*set_idle_time)(RawAddress *bd_addr, uint8_t idleTime);

    
    bt_status_t (*get_report)(RawAddress *bd_addr, bthh_report_type_t reportType, uint8_t reportId, int bufferSize);

    
    bt_status_t (*set_report)(RawAddress *bd_addr, bthh_report_type_t reportType, char* report);

    
    bt_status_t (*send_data)(RawAddress *bd_addr, char* data);

    
    void  (*cleanup)( void );

} bthh_interface_t;
__END_DECLS

#endif 


