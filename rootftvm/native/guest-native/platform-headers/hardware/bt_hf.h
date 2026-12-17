















#ifndef ANDROID_INCLUDE_BT_HF_H
#define ANDROID_INCLUDE_BT_HF_H

__BEGIN_DECLS


typedef enum {
    BTHF_AT_RESPONSE_ERROR = 0,
    BTHF_AT_RESPONSE_OK
} bthf_at_response_t;

typedef enum {
    BTHF_CONNECTION_STATE_DISCONNECTED = 0,
    BTHF_CONNECTION_STATE_CONNECTING,
    BTHF_CONNECTION_STATE_CONNECTED,
    BTHF_CONNECTION_STATE_SLC_CONNECTED,
    BTHF_CONNECTION_STATE_DISCONNECTING
} bthf_connection_state_t;

typedef enum {
    BTHF_AUDIO_STATE_DISCONNECTED = 0,
    BTHF_AUDIO_STATE_CONNECTING,
    BTHF_AUDIO_STATE_CONNECTED,
    BTHF_AUDIO_STATE_DISCONNECTING
} bthf_audio_state_t;

typedef enum {
    BTHF_VR_STATE_STOPPED = 0,
    BTHF_VR_STATE_STARTED
} bthf_vr_state_t;

typedef enum {
    BTHF_VOLUME_TYPE_SPK = 0,
    BTHF_VOLUME_TYPE_MIC
} bthf_volume_type_t;


typedef enum
{
    BTHF_NREC_STOP,
    BTHF_NREC_START
} bthf_nrec_t;


typedef enum
{
   BTHF_WBS_NONE,
   BTHF_WBS_NO,
   BTHF_WBS_YES
}bthf_wbs_config_t;


typedef enum
{
    BTHF_CHLD_TYPE_RELEASEHELD,              
    BTHF_CHLD_TYPE_RELEASEACTIVE_ACCEPTHELD, 
    BTHF_CHLD_TYPE_HOLDACTIVE_ACCEPTHELD,    
    BTHF_CHLD_TYPE_ADDHELDTOCONF,            
} bthf_chld_type_t;



typedef enum
{
    BTHF_HF_IND_ENHANCED_DRIVER_SAFETY = 1,
    BTHF_HF_IND_BATTERY_LEVEL_STATUS = 2,
} bthf_hf_ind_type_t;

typedef enum
{
    BTHF_HF_IND_DISABLED = 0,
    BTHF_HF_IND_ENABLED,
} bthf_hf_ind_status_t;




typedef void (* bthf_connection_state_callback)(bthf_connection_state_t state, RawAddress *bd_addr);




typedef void (* bthf_audio_state_callback)(bthf_audio_state_t state, RawAddress *bd_addr);




typedef void (* bthf_vr_cmd_callback)(bthf_vr_state_t state, RawAddress *bd_addr);



typedef void (* bthf_answer_call_cmd_callback)(RawAddress *bd_addr);



typedef void (* bthf_hangup_call_cmd_callback)(RawAddress *bd_addr);




typedef void (* bthf_volume_cmd_callback)(bthf_volume_type_t type, int volume, RawAddress *bd_addr);




typedef void (* bthf_dial_call_cmd_callback)(char *number, RawAddress *bd_addr);




typedef void (* bthf_dtmf_cmd_callback)(char tone, RawAddress *bd_addr);




typedef void (* bthf_nrec_cmd_callback)(bthf_nrec_t nrec, RawAddress *bd_addr);




typedef void (* bthf_wbs_callback)(bthf_wbs_config_t wbs, RawAddress *bd_addr);




typedef void (* bthf_chld_cmd_callback)(bthf_chld_type_t chld, RawAddress *bd_addr);



typedef void (* bthf_cnum_cmd_callback)(RawAddress *bd_addr);



typedef void (* bthf_cind_cmd_callback)(RawAddress *bd_addr);



typedef void (* bthf_cops_cmd_callback)(RawAddress *bd_addr);



typedef void (* bthf_clcc_cmd_callback) (RawAddress *bd_addr);




typedef void (* bthf_unknown_at_cmd_callback)(char *at_string, RawAddress *bd_addr);



typedef void (* bthf_key_pressed_cmd_callback)(RawAddress *bd_addr);



typedef void (* bthf_bind_cmd_callback)(char *at_string, RawAddress *bd_addr);



typedef void (* bthf_biev_cmd_callback)(bthf_hf_ind_type_t ind_id, int ind_value,
                                        RawAddress *bd_addr);


typedef struct {
    
    size_t      size;
    bthf_connection_state_callback  connection_state_cb;
    bthf_audio_state_callback       audio_state_cb;
    bthf_vr_cmd_callback            vr_cmd_cb;
    bthf_answer_call_cmd_callback   answer_call_cmd_cb;
    bthf_hangup_call_cmd_callback   hangup_call_cmd_cb;
    bthf_volume_cmd_callback        volume_cmd_cb;
    bthf_dial_call_cmd_callback     dial_call_cmd_cb;
    bthf_dtmf_cmd_callback          dtmf_cmd_cb;
    bthf_nrec_cmd_callback          nrec_cmd_cb;
    bthf_wbs_callback               wbs_cb;
    bthf_chld_cmd_callback          chld_cmd_cb;
    bthf_cnum_cmd_callback          cnum_cmd_cb;
    bthf_cind_cmd_callback          cind_cmd_cb;
    bthf_cops_cmd_callback          cops_cmd_cb;
    bthf_clcc_cmd_callback          clcc_cmd_cb;
    bthf_unknown_at_cmd_callback    unknown_at_cmd_cb;
    bthf_bind_cmd_callback          bind_cb;
    bthf_biev_cmd_callback          biev_cb;
    bthf_key_pressed_cmd_callback   key_pressed_cmd_cb;
} bthf_callbacks_t;


typedef enum
{
    BTHF_NETWORK_STATE_NOT_AVAILABLE = 0,
    BTHF_NETWORK_STATE_AVAILABLE
} bthf_network_state_t;


typedef enum
{
    BTHF_SERVICE_TYPE_HOME = 0,
    BTHF_SERVICE_TYPE_ROAMING
} bthf_service_type_t;

typedef enum {
    BTHF_CALL_STATE_ACTIVE = 0,
    BTHF_CALL_STATE_HELD,
    BTHF_CALL_STATE_DIALING,
    BTHF_CALL_STATE_ALERTING,
    BTHF_CALL_STATE_INCOMING,
    BTHF_CALL_STATE_WAITING,
    BTHF_CALL_STATE_IDLE
} bthf_call_state_t;

typedef enum {
    BTHF_CALL_DIRECTION_OUTGOING = 0,
    BTHF_CALL_DIRECTION_INCOMING
} bthf_call_direction_t;

typedef enum {
    BTHF_CALL_TYPE_VOICE = 0,
    BTHF_CALL_TYPE_DATA,
    BTHF_CALL_TYPE_FAX
} bthf_call_mode_t;

typedef enum {
    BTHF_CALL_MPTY_TYPE_SINGLE = 0,
    BTHF_CALL_MPTY_TYPE_MULTI
} bthf_call_mpty_type_t;

typedef enum {
    BTHF_CALL_ADDRTYPE_UNKNOWN = 0x81,
    BTHF_CALL_ADDRTYPE_INTERNATIONAL = 0x91
} bthf_call_addrtype_t;

typedef struct {

    
    size_t          size;
    


    bt_status_t (*init)( bthf_callbacks_t* callbacks, int max_hf_clients, bool inband_ringing_supported);

    
    bt_status_t (*connect)( RawAddress *bd_addr );

    
    bt_status_t (*disconnect)( RawAddress *bd_addr );

    
    bt_status_t (*connect_audio)( RawAddress *bd_addr );

    
    bt_status_t (*disconnect_audio)( RawAddress *bd_addr );

    
    bt_status_t (*start_voice_recognition)( RawAddress *bd_addr );

    
    bt_status_t (*stop_voice_recognition)( RawAddress *bd_addr );

    
    bt_status_t (*volume_control) (bthf_volume_type_t type, int volume, RawAddress *bd_addr );

    
    bt_status_t (*device_status_notification)(bthf_network_state_t ntk_state, bthf_service_type_t svc_type, int signal,
                           int batt_chg);

    
    bt_status_t (*cops_response)(const char *cops, RawAddress *bd_addr );

    
    bt_status_t (*cind_response)(int svc, int num_active, int num_held, bthf_call_state_t call_setup_state,
                                 int signal, int roam, int batt_chg, RawAddress *bd_addr );

    
    bt_status_t (*formatted_at_response)(const char *rsp, RawAddress *bd_addr );

    



    bt_status_t (*at_response) (bthf_at_response_t response_code, int error_code, RawAddress *bd_addr );

    



    bt_status_t (*clcc_response) (int index, bthf_call_direction_t dir,
                                bthf_call_state_t state, bthf_call_mode_t mode,
                                bthf_call_mpty_type_t mpty, const char *number,
                                bthf_call_addrtype_t type, RawAddress *bd_addr );

    






    bt_status_t (*phone_state_change) (int num_active, int num_held, bthf_call_state_t call_setup_state,
                                       const char *number, bthf_call_addrtype_t type);

    
    void  (*cleanup)( void );

    
    bt_status_t (*configure_wbs)( RawAddress *bd_addr ,bthf_wbs_config_t config );

    
    bt_status_t (*bind_response)(bthf_hf_ind_type_t ind_id, bthf_hf_ind_status_t ind_status,
                                 RawAddress *bd_addr);

    
    bt_status_t (*set_sco_allowed)(bool value);
} bthf_interface_t;

__END_DECLS

#endif 
