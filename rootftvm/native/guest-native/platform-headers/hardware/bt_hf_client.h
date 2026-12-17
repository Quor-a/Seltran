















#ifndef ANDROID_INCLUDE_BT_HF_CLIENT_H
#define ANDROID_INCLUDE_BT_HF_CLIENT_H

__BEGIN_DECLS

typedef enum {
    BTHF_CLIENT_CONNECTION_STATE_DISCONNECTED = 0,
    BTHF_CLIENT_CONNECTION_STATE_CONNECTING,
    BTHF_CLIENT_CONNECTION_STATE_CONNECTED,
    BTHF_CLIENT_CONNECTION_STATE_SLC_CONNECTED,
    BTHF_CLIENT_CONNECTION_STATE_DISCONNECTING
} bthf_client_connection_state_t;

typedef enum {
    BTHF_CLIENT_AUDIO_STATE_DISCONNECTED = 0,
    BTHF_CLIENT_AUDIO_STATE_CONNECTING,
    BTHF_CLIENT_AUDIO_STATE_CONNECTED,
    BTHF_CLIENT_AUDIO_STATE_CONNECTED_MSBC,
} bthf_client_audio_state_t;

typedef enum {
    BTHF_CLIENT_VR_STATE_STOPPED = 0,
    BTHF_CLIENT_VR_STATE_STARTED
} bthf_client_vr_state_t;

typedef enum {
    BTHF_CLIENT_VOLUME_TYPE_SPK = 0,
    BTHF_CLIENT_VOLUME_TYPE_MIC
} bthf_client_volume_type_t;

typedef enum
{
    BTHF_CLIENT_NETWORK_STATE_NOT_AVAILABLE = 0,
    BTHF_CLIENT_NETWORK_STATE_AVAILABLE
} bthf_client_network_state_t;

typedef enum
{
    BTHF_CLIENT_SERVICE_TYPE_HOME = 0,
    BTHF_CLIENT_SERVICE_TYPE_ROAMING
} bthf_client_service_type_t;

typedef enum {
    BTHF_CLIENT_CALL_STATE_ACTIVE = 0,
    BTHF_CLIENT_CALL_STATE_HELD,
    BTHF_CLIENT_CALL_STATE_DIALING,
    BTHF_CLIENT_CALL_STATE_ALERTING,
    BTHF_CLIENT_CALL_STATE_INCOMING,
    BTHF_CLIENT_CALL_STATE_WAITING,
    BTHF_CLIENT_CALL_STATE_HELD_BY_RESP_HOLD,
} bthf_client_call_state_t;

typedef enum {
    BTHF_CLIENT_CALL_NO_CALLS_IN_PROGRESS = 0,
    BTHF_CLIENT_CALL_CALLS_IN_PROGRESS
} bthf_client_call_t;

typedef enum {
    BTHF_CLIENT_CALLSETUP_NONE = 0,
    BTHF_CLIENT_CALLSETUP_INCOMING,
    BTHF_CLIENT_CALLSETUP_OUTGOING,
    BTHF_CLIENT_CALLSETUP_ALERTING

} bthf_client_callsetup_t;

typedef enum {
    BTHF_CLIENT_CALLHELD_NONE = 0,
    BTHF_CLIENT_CALLHELD_HOLD_AND_ACTIVE,
    BTHF_CLIENT_CALLHELD_HOLD,
} bthf_client_callheld_t;

typedef enum {
    BTHF_CLIENT_RESP_AND_HOLD_HELD = 0,
    BTRH_CLIENT_RESP_AND_HOLD_ACCEPT,
    BTRH_CLIENT_RESP_AND_HOLD_REJECT,
} bthf_client_resp_and_hold_t;

typedef enum {
    BTHF_CLIENT_CALL_DIRECTION_OUTGOING = 0,
    BTHF_CLIENT_CALL_DIRECTION_INCOMING
} bthf_client_call_direction_t;

typedef enum {
    BTHF_CLIENT_CALL_MPTY_TYPE_SINGLE = 0,
    BTHF_CLIENT_CALL_MPTY_TYPE_MULTI
} bthf_client_call_mpty_type_t;

typedef enum {
    BTHF_CLIENT_CMD_COMPLETE_OK = 0,
    BTHF_CLIENT_CMD_COMPLETE_ERROR,
    BTHF_CLIENT_CMD_COMPLETE_ERROR_NO_CARRIER,
    BTHF_CLIENT_CMD_COMPLETE_ERROR_BUSY,
    BTHF_CLIENT_CMD_COMPLETE_ERROR_NO_ANSWER,
    BTHF_CLIENT_CMD_COMPLETE_ERROR_DELAYED,
    BTHF_CLIENT_CMD_COMPLETE_ERROR_BLACKLISTED,
    BTHF_CLIENT_CMD_COMPLETE_ERROR_CME
} bthf_client_cmd_complete_t;

typedef enum {
    BTHF_CLIENT_CALL_ACTION_CHLD_0 = 0,
    BTHF_CLIENT_CALL_ACTION_CHLD_1,
    BTHF_CLIENT_CALL_ACTION_CHLD_2,
    BTHF_CLIENT_CALL_ACTION_CHLD_3,
    BTHF_CLIENT_CALL_ACTION_CHLD_4,
    BTHF_CLIENT_CALL_ACTION_CHLD_1x,
    BTHF_CLIENT_CALL_ACTION_CHLD_2x,
    BTHF_CLIENT_CALL_ACTION_ATA,
    BTHF_CLIENT_CALL_ACTION_CHUP,
    BTHF_CLIENT_CALL_ACTION_BTRH_0,
    BTHF_CLIENT_CALL_ACTION_BTRH_1,
    BTHF_CLIENT_CALL_ACTION_BTRH_2,
} bthf_client_call_action_t;

typedef enum {
    BTHF_CLIENT_SERVICE_UNKNOWN = 0,
    BTHF_CLIENT_SERVICE_VOICE,
    BTHF_CLIENT_SERVICE_FAX
} bthf_client_subscriber_service_type_t;

typedef enum {
    BTHF_CLIENT_IN_BAND_RINGTONE_NOT_PROVIDED = 0,
    BTHF_CLIENT_IN_BAND_RINGTONE_PROVIDED,
} bthf_client_in_band_ring_state_t;


#define BTHF_CLIENT_PEER_FEAT_3WAY   0x00000001  
#define BTHF_CLIENT_PEER_FEAT_ECNR   0x00000002  
#define BTHF_CLIENT_PEER_FEAT_VREC   0x00000004  
#define BTHF_CLIENT_PEER_FEAT_INBAND 0x00000008  
#define BTHF_CLIENT_PEER_FEAT_VTAG   0x00000010  
#define BTHF_CLIENT_PEER_FEAT_REJECT 0x00000020  
#define BTHF_CLIENT_PEER_FEAT_ECS    0x00000040  
#define BTHF_CLIENT_PEER_FEAT_ECC    0x00000080  
#define BTHF_CLIENT_PEER_FEAT_EXTERR 0x00000100  
#define BTHF_CLIENT_PEER_FEAT_CODEC  0x00000200  


#define BTHF_CLIENT_CHLD_FEAT_REL           0x00000001  
#define BTHF_CLIENT_CHLD_FEAT_REL_ACC       0x00000002  

#define BTHF_CLIENT_CHLD_FEAT_REL_X         0x00000004  
#define BTHF_CLIENT_CHLD_FEAT_HOLD_ACC      0x00000008  

#define BTHF_CLIENT_CHLD_FEAT_PRIV_X        0x00000010  

#define BTHF_CLIENT_CHLD_FEAT_MERGE         0x00000020  
#define BTHF_CLIENT_CHLD_FEAT_MERGE_DETACH  0x00000040  






typedef void (* bthf_client_connection_state_callback)(const RawAddress *bd_addr,
                                                       bthf_client_connection_state_t state,
                                                       unsigned int peer_feat,
                                                       unsigned int chld_feat);




typedef void (* bthf_client_audio_state_callback)(const RawAddress *bd_addr,
                                                  bthf_client_audio_state_t state);




typedef void (* bthf_client_vr_cmd_callback)(const RawAddress *bd_addr, bthf_client_vr_state_t state);



typedef void (* bthf_client_network_state_callback) (const RawAddress *bd_addr,
                                                     bthf_client_network_state_t state);



typedef void (* bthf_client_network_roaming_callback) (const RawAddress *bd_addr,
                                                       bthf_client_service_type_t type);



typedef void (* bthf_client_network_signal_callback) (const RawAddress *bd_addr,
                                                      int signal_strength);



typedef void (* bthf_client_battery_level_callback) (const RawAddress *bd_addr,
                                                     int battery_level);



typedef void (* bthf_client_current_operator_callback) (const RawAddress *bd_addr,
                                                        const char *name);



typedef void (* bthf_client_call_callback) (const RawAddress *bd_addr, bthf_client_call_t call);



typedef void (* bthf_client_callsetup_callback) (const RawAddress *bd_addr,
                                                 bthf_client_callsetup_t callsetup);



typedef void (* bthf_client_callheld_callback) (const RawAddress *bd_addr,
                                                bthf_client_callheld_t callheld);



typedef void (* bthf_client_resp_and_hold_callback) (const RawAddress *bd_addr,
                                                     bthf_client_resp_and_hold_t resp_and_hold);




typedef void (* bthf_client_clip_callback) (const RawAddress *bd_addr, const char *number);




typedef void (* bthf_client_call_waiting_callback) (const RawAddress *bd_addr, const char *number);





typedef void (*bthf_client_current_calls) (const RawAddress *bd_addr, int index,
                                           bthf_client_call_direction_t dir,
                                           bthf_client_call_state_t state,
                                           bthf_client_call_mpty_type_t mpty,
                                           const char *number);



typedef void (*bthf_client_volume_change_callback) (const RawAddress *bd_addr,
                                                    bthf_client_volume_type_t type,
                                                    int volume);




typedef void (*bthf_client_cmd_complete_callback) (const RawAddress *bd_addr,
                                                   bthf_client_cmd_complete_t type,
                                                   int cme);



typedef void (* bthf_client_subscriber_info_callback) (const RawAddress *bd_addr,
                                                       const char *name,
                                                       bthf_client_subscriber_service_type_t type);



typedef void (* bthf_client_in_band_ring_tone_callback) (const RawAddress *bd_addr,
                                                         bthf_client_in_band_ring_state_t state);




typedef void (* bthf_client_last_voice_tag_number_callback) (const RawAddress *bd_addr,
                                                             const char *number);




typedef void (* bthf_client_ring_indication_callback) (const RawAddress *bd_addr);


typedef struct {
    
    size_t      size;
    bthf_client_connection_state_callback  connection_state_cb;
    bthf_client_audio_state_callback       audio_state_cb;
    bthf_client_vr_cmd_callback            vr_cmd_cb;
    bthf_client_network_state_callback     network_state_cb;
    bthf_client_network_roaming_callback   network_roaming_cb;
    bthf_client_network_signal_callback    network_signal_cb;
    bthf_client_battery_level_callback     battery_level_cb;
    bthf_client_current_operator_callback  current_operator_cb;
    bthf_client_call_callback              call_cb;
    bthf_client_callsetup_callback         callsetup_cb;
    bthf_client_callheld_callback          callheld_cb;
    bthf_client_resp_and_hold_callback     resp_and_hold_cb;
    bthf_client_clip_callback              clip_cb;
    bthf_client_call_waiting_callback      call_waiting_cb;
    bthf_client_current_calls              current_calls_cb;
    bthf_client_volume_change_callback     volume_change_cb;
    bthf_client_cmd_complete_callback      cmd_complete_cb;
    bthf_client_subscriber_info_callback   subscriber_info_cb;
    bthf_client_in_band_ring_tone_callback in_band_ring_tone_cb;
    bthf_client_last_voice_tag_number_callback last_voice_tag_number_callback;
    bthf_client_ring_indication_callback   ring_indication_cb;
} bthf_client_callbacks_t;


typedef struct {

    
    size_t size;
    


    bt_status_t (*init)(bthf_client_callbacks_t* callbacks);

    
    bt_status_t (*connect)(RawAddress *bd_addr);

    
    bt_status_t (*disconnect)(const RawAddress *bd_addr);

    
    bt_status_t (*connect_audio)(const RawAddress *bd_addr);

    
    bt_status_t (*disconnect_audio)(const RawAddress *bd_addr);

    
    bt_status_t (*start_voice_recognition)(const RawAddress *bd_addr);

    
    bt_status_t (*stop_voice_recognition)(const RawAddress *bd_addr);

    
    bt_status_t (*volume_control) (const RawAddress *bd_addr,
                                   bthf_client_volume_type_t type,
                                   int volume);

    

    bt_status_t (*dial) (const RawAddress *bd_addr, const char *number);

    
    bt_status_t (*dial_memory) (const RawAddress *bd_addr, int location);

    


    bt_status_t (*handle_call_action) (const RawAddress *bd_addr,
                                       bthf_client_call_action_t action,
                                       int idx);

    
    bt_status_t (*query_current_calls) (const RawAddress *bd_addr);

    
    bt_status_t (*query_current_operator_name) (const RawAddress *bd_addr);

    
    bt_status_t (*retrieve_subscriber_info) (const RawAddress *bd_addr);

    
    bt_status_t (*send_dtmf) (const RawAddress *bd_addr, char code);

    
    bt_status_t (*request_last_voice_tag_number) (const RawAddress *bd_addr);

    
    void (*cleanup)(void);

    
    bt_status_t (*send_at_cmd) (const RawAddress *bd_addr, int cmd, int val1, int val2, const char *arg);
} bthf_client_interface_t;

__END_DECLS

#endif 
