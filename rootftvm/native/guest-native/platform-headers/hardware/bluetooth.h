















#ifndef ANDROID_INCLUDE_BLUETOOTH_H
#define ANDROID_INCLUDE_BLUETOOTH_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/cdefs.h>
#include <sys/types.h>

#include <hardware/hardware.h>

#include <raw_address.h>

__BEGIN_DECLS





#define BT_HARDWARE_MODULE_ID "bluetooth"
#define BT_STACK_MODULE_ID "bluetooth"
#define BT_STACK_TEST_MODULE_ID "bluetooth_test"




#define BT_PROFILE_HANDSFREE_ID "handsfree"
#define BT_PROFILE_HANDSFREE_CLIENT_ID "handsfree_client"
#define BT_PROFILE_ADVANCED_AUDIO_ID "a2dp"
#define BT_PROFILE_ADVANCED_AUDIO_SINK_ID "a2dp_sink"
#define BT_PROFILE_HEALTH_ID "health"
#define BT_PROFILE_SOCKETS_ID "socket"
#define BT_PROFILE_HIDHOST_ID "hidhost"
#define BT_PROFILE_HIDDEV_ID "hiddev"
#define BT_PROFILE_PAN_ID "pan"
#define BT_PROFILE_MAP_CLIENT_ID "map_client"
#define BT_PROFILE_SDP_CLIENT_ID "sdp"
#define BT_PROFILE_GATT_ID "gatt"
#define BT_PROFILE_AV_RC_ID "avrcp"
#define BT_PROFILE_AV_RC_CTRL_ID "avrcp_ctrl"


#define BT_TEST_INTERFACE_MCAP_ID "mcap_test"


typedef struct {
    uint8_t name[249];
} __attribute__((packed))bt_bdname_t;


typedef enum {
    BT_SCAN_MODE_NONE,
    BT_SCAN_MODE_CONNECTABLE,
    BT_SCAN_MODE_CONNECTABLE_DISCOVERABLE
} bt_scan_mode_t;


typedef enum {
    BT_STATE_OFF,
    BT_STATE_ON
}   bt_state_t;




typedef enum {
    BT_STATUS_SUCCESS,
    BT_STATUS_FAIL,
    BT_STATUS_NOT_READY,
    BT_STATUS_NOMEM,
    BT_STATUS_BUSY,
    BT_STATUS_DONE,        
    BT_STATUS_UNSUPPORTED,
    BT_STATUS_PARM_INVALID,
    BT_STATUS_UNHANDLED,
    BT_STATUS_AUTH_FAILURE,
    BT_STATUS_RMT_DEV_DOWN,
    BT_STATUS_AUTH_REJECTED,
    BT_STATUS_JNI_ENVIRONMENT_ERROR,
    BT_STATUS_JNI_THREAD_ATTACH_ERROR,
    BT_STATUS_WAKELOCK_ERROR
} bt_status_t;


typedef struct {
    uint8_t pin[16];
} __attribute__((packed))bt_pin_code_t;

typedef struct {
    uint8_t status;
    uint8_t ctrl_state;     
    uint64_t tx_time;       
    uint64_t rx_time;       
    uint64_t idle_time;     
    uint64_t energy_used;   
} __attribute__((packed))bt_activity_energy_info;

typedef struct {
    int32_t app_uid;
    uint64_t tx_bytes;
    uint64_t rx_bytes;
} __attribute__((packed))bt_uid_traffic_t;


typedef enum {
    BT_DISCOVERY_STOPPED,
    BT_DISCOVERY_STARTED
} bt_discovery_state_t;


typedef enum {
    BT_ACL_STATE_CONNECTED,
    BT_ACL_STATE_DISCONNECTED
} bt_acl_state_t;


typedef struct {
   uint8_t uu[16];
} bt_uuid_t;


typedef struct
{
   bt_uuid_t uuid;
   uint16_t channel;
   char name[256]; 
} bt_service_record_t;



typedef struct
{
   int version;
   int sub_ver;
   int manufacturer;
} bt_remote_version_t;

typedef struct
{
    uint16_t version_supported;
    uint8_t local_privacy_enabled;
    uint8_t max_adv_instance;
    uint8_t rpa_offload_supported;
    uint8_t max_irk_list_size;
    uint8_t max_adv_filter_supported;
    uint8_t activity_energy_info_supported;
    uint16_t scan_result_storage_size;
    uint16_t total_trackable_advertisers;
    bool extended_scan_support;
    bool debug_logging_supported;
    bool le_2m_phy_supported;
    bool le_coded_phy_supported;
    bool le_extended_advertising_supported;
    bool le_periodic_advertising_supported;
    uint16_t le_maximum_advertising_data_length;
}bt_local_le_features_t;


typedef enum {
    
    




    BT_PROPERTY_BDNAME = 0x1,
    




    BT_PROPERTY_BDADDR,
    




    BT_PROPERTY_UUIDS,
    




    BT_PROPERTY_CLASS_OF_DEVICE,
    




    BT_PROPERTY_TYPE_OF_DEVICE,
    




    BT_PROPERTY_SERVICE_RECORD,

    
    




    BT_PROPERTY_ADAPTER_SCAN_MODE,
    





    BT_PROPERTY_ADAPTER_BONDED_DEVICES,
    




    BT_PROPERTY_ADAPTER_DISCOVERY_TIMEOUT,

    
    




    BT_PROPERTY_REMOTE_FRIENDLY_NAME,
    




    BT_PROPERTY_REMOTE_RSSI,
    





    BT_PROPERTY_REMOTE_VERSION_INFO,

    




    BT_PROPERTY_LOCAL_LE_FEATURES,

    BT_PROPERTY_REMOTE_DEVICE_TIMESTAMP = 0xFF,
} bt_property_type_t;


typedef struct
{
    bt_property_type_t type;
    int len;
    void *val;
} bt_property_t;


typedef struct
{
   uint8_t le_bt_dev_addr[7]; 
   uint8_t c192[16]; 
   uint8_t r192[16]; 
   uint8_t c256[16]; 
   uint8_t r256[16]; 
   uint8_t sm_tk[16]; 
   uint8_t le_sc_c[16]; 
   uint8_t le_sc_r[16]; 
} bt_out_of_band_data_t;




typedef enum {
    BT_DEVICE_DEVTYPE_BREDR = 0x1,
    BT_DEVICE_DEVTYPE_BLE,
    BT_DEVICE_DEVTYPE_DUAL
} bt_device_type_t;

typedef enum {
    BT_BOND_STATE_NONE,
    BT_BOND_STATE_BONDING,
    BT_BOND_STATE_BONDED
} bt_bond_state_t;


typedef enum {
    BT_SSP_VARIANT_PASSKEY_CONFIRMATION,
    BT_SSP_VARIANT_PASSKEY_ENTRY,
    BT_SSP_VARIANT_CONSENT,
    BT_SSP_VARIANT_PASSKEY_NOTIFICATION
} bt_ssp_variant_t;

#define BT_MAX_NUM_UUIDS 32




typedef void (*adapter_state_changed_callback)(bt_state_t state);










typedef void (*adapter_properties_callback)(bt_status_t status,
                                               int num_properties,
                                               bt_property_t *properties);





typedef void (*remote_device_properties_callback)(bt_status_t status,
                                                       RawAddress *bd_addr,
                                                       int num_properties,
                                                       bt_property_t *properties);




typedef void (*device_found_callback)(int num_properties,
                                         bt_property_t *properties);


typedef void (*discovery_state_changed_callback)(bt_discovery_state_t state);


typedef void (*pin_request_callback)(RawAddress *remote_bd_addr,
                                        bt_bdname_t *bd_name, uint32_t cod, bool min_16_digit);






typedef void (*ssp_request_callback)(RawAddress *remote_bd_addr,
                                        bt_bdname_t *bd_name,
                                        uint32_t cod,
                                        bt_ssp_variant_t pairing_variant,
                                     uint32_t pass_key);



typedef void (*bond_state_changed_callback)(bt_status_t status,
                                               RawAddress *remote_bd_addr,
                                               bt_bond_state_t state);


typedef void (*acl_state_changed_callback)(bt_status_t status, RawAddress *remote_bd_addr,
                                            bt_acl_state_t state);

typedef enum {
    ASSOCIATE_JVM,
    DISASSOCIATE_JVM
} bt_cb_thread_evt;




typedef void (*callback_thread_event)(bt_cb_thread_evt evt);



typedef void (*dut_mode_recv_callback)(uint16_t opcode, uint8_t *buf, uint8_t len);




typedef void (*le_test_mode_callback)(bt_status_t status, uint16_t num_packets);










typedef void (*energy_info_callback)(bt_activity_energy_info *energy_info,
                                     bt_uid_traffic_t *uid_data);





typedef struct {
    
    size_t size;
    adapter_state_changed_callback adapter_state_changed_cb;
    adapter_properties_callback adapter_properties_cb;
    remote_device_properties_callback remote_device_properties_cb;
    device_found_callback device_found_cb;
    discovery_state_changed_callback discovery_state_changed_cb;
    pin_request_callback pin_request_cb;
    ssp_request_callback ssp_request_cb;
    bond_state_changed_callback bond_state_changed_cb;
    acl_state_changed_callback acl_state_changed_cb;
    callback_thread_event thread_evt_cb;
    dut_mode_recv_callback dut_mode_recv_cb;
    le_test_mode_callback le_test_mode_cb;
    energy_info_callback energy_info_cb;
} bt_callbacks_t;

typedef void (*alarm_cb)(void *data);
typedef bool (*set_wake_alarm_callout)(uint64_t delay_millis, bool should_wake, alarm_cb cb, void *data);
typedef int (*acquire_wake_lock_callout)(const char *lock_name);
typedef int (*release_wake_lock_callout)(const char *lock_name);





typedef struct {
  
  size_t size;

  set_wake_alarm_callout set_wake_alarm;
  acquire_wake_lock_callout acquire_wake_lock;
  release_wake_lock_callout release_wake_lock;
} bt_os_callouts_t;





















typedef struct {
    
    size_t size;
    




    int (*init)(bt_callbacks_t* callbacks, bool is_atv);

    
    int (*enable)(bool guest_mode);

    
    int (*disable)(void);

    
    void (*cleanup)(void);

    
    int (*get_adapter_properties)(void);

    
    int (*get_adapter_property)(bt_property_type_t type);

    
    


    int (*set_adapter_property)(const bt_property_t *property);

    
    int (*get_remote_device_properties)(RawAddress *remote_addr);

    
    int (*get_remote_device_property)(RawAddress *remote_addr,
                                      bt_property_type_t type);

    
    int (*set_remote_device_property)(RawAddress *remote_addr,
                                      const bt_property_t *property);

    
    int (*get_remote_service_record)(RawAddress *remote_addr,
                                     bt_uuid_t *uuid);

    
    int (*get_remote_services)(RawAddress *remote_addr);

    
    int (*start_discovery)(void);

    
    int (*cancel_discovery)(void);

    
    int (*create_bond)(const RawAddress *bd_addr, int transport);

    
    int (*create_bond_out_of_band)(const RawAddress *bd_addr, int transport,
                                   const bt_out_of_band_data_t *oob_data);

    
    int (*remove_bond)(const RawAddress *bd_addr);

    
    int (*cancel_bond)(const RawAddress *bd_addr);

    




    int (*get_connection_state)(const RawAddress *bd_addr);

    
    
    int (*pin_reply)(const RawAddress *bd_addr, uint8_t accept,
                     uint8_t pin_len, bt_pin_code_t *pin_code);

    




    int (*ssp_reply)(const RawAddress *bd_addr, bt_ssp_variant_t variant,
                     uint8_t accept, uint32_t passkey);

    
    const void* (*get_profile_interface) (const char *profile_id);

    
    
    int (*dut_mode_configure)(uint8_t enable);

    
    int (*dut_mode_send)(uint16_t opcode, uint8_t *buf, uint8_t len);
    
    
    int (*le_test_mode)(uint16_t opcode, uint8_t *buf, uint8_t len);

    


    int (*set_os_callouts)(bt_os_callouts_t *callouts);

    


    int (*read_energy_info)();

    





    void (*dump)(int fd, const char **arguments);

    


    int (*config_clear)(void);

    


    void (*interop_database_clear)(void);

    




    void (*interop_database_add)(uint16_t feature, const RawAddress *addr, size_t len);
} bt_interface_t;





typedef struct {
    struct hw_device_t common;
    const bt_interface_t* (*get_bluetooth_interface)();
} bluetooth_device_t;

typedef bluetooth_device_t bluetooth_module_t;


__END_DECLS

#endif 
