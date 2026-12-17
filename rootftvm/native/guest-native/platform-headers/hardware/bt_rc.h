















#ifndef ANDROID_INCLUDE_BT_RC_H
#define ANDROID_INCLUDE_BT_RC_H

__BEGIN_DECLS


#define BT_RC_NUM_APP 1


#define BTRC_MAX_ATTR_STR_LEN       (1 << 16)
#define BTRC_UID_SIZE               8
#define BTRC_MAX_APP_SETTINGS       8
#define BTRC_MAX_FOLDER_DEPTH       4
#define BTRC_MAX_APP_ATTR_SIZE      16
#define BTRC_MAX_ELEM_ATTR_SIZE     8
#define BTRC_FEATURE_BIT_MASK_SIZE 16


#define BTRC_SCOPE_PLAYER_LIST  0x00 
#define BTRC_SCOPE_FILE_SYSTEM  0x01 
#define BTRC_SCOPE_SEARCH  0x02 
#define BTRC_SCOPE_NOW_PLAYING   0x03 


#define BTRC_CHARSET_ID_UTF8  0x006A


#define BTRC_ITEM_PLAYER  0x01 
#define BTRC_ITEM_FOLDER  0x02 
#define BTRC_ITEM_MEDIA   0x03 


#define BTRC_MEDIA_ATTR_ID_INVALID               -1
#define BTRC_MEDIA_ATTR_ID_TITLE                 0x00000001
#define BTRC_MEDIA_ATTR_ID_ARTIST                0x00000002
#define BTRC_MEDIA_ATTR_ID_ALBUM                 0x00000003
#define BTRC_MEDIA_ATTR_ID_TRACK_NUM             0x00000004
#define BTRC_MEDIA_ATTR_ID_NUM_TRACKS            0x00000005
#define BTRC_MEDIA_ATTR_ID_GENRE                 0x00000006
#define BTRC_MEDIA_ATTR_ID_PLAYING_TIME          0x00000007        


#define BTRC_FOLDER_TYPE_MIXED      0x00
#define BTRC_FOLDER_TYPE_TITLES     0x01
#define BTRC_FOLDER_TYPE_ALBUMS     0x02
#define BTRC_FOLDER_TYPE_ARTISTS    0x03
#define BTRC_FOLDER_TYPE_GENRES     0x04
#define BTRC_FOLDER_TYPE_PLAYLISTS  0x05
#define BTRC_FOLDER_TYPE_YEARS      0x06


#define BTRC_MEDIA_TYPE_AUDIO  0x00 
#define BTRC_MEDIA_TYPE_VIDEO  0x01 


#define BTRC_NUM_ATTR_NONE 0xFF 
#define BTRC_NUM_ATTR_ALL  0X00 

#define BTRC_HANDLE_NONE 0xFF

typedef uint8_t btrc_uid_t[BTRC_UID_SIZE];

typedef enum {
    BTRC_CONNECTION_STATE_DISCONNECTED = 0,
    BTRC_CONNECTION_STATE_CONNECTED
} btrc_connection_state_t;

typedef enum {
    BTRC_FEAT_NONE = 0x00,    
    BTRC_FEAT_METADATA = 0x01,    
    BTRC_FEAT_ABSOLUTE_VOLUME = 0x02,    
    BTRC_FEAT_BROWSE = 0x04,    
} btrc_remote_features_t;

typedef enum {
    BTRC_PLAYSTATE_STOPPED = 0x00,    
    BTRC_PLAYSTATE_PLAYING = 0x01,    
    BTRC_PLAYSTATE_PAUSED = 0x02,    
    BTRC_PLAYSTATE_FWD_SEEK = 0x03,    
    BTRC_PLAYSTATE_REV_SEEK = 0x04,    
    BTRC_PLAYSTATE_ERROR = 0xFF,    
} btrc_play_status_t;

typedef enum {
    BTRC_EVT_PLAY_STATUS_CHANGED = 0x01,
    BTRC_EVT_TRACK_CHANGE = 0x02,
    BTRC_EVT_TRACK_REACHED_END = 0x03,
    BTRC_EVT_TRACK_REACHED_START = 0x04,
    BTRC_EVT_PLAY_POS_CHANGED = 0x05,
    BTRC_EVT_APP_SETTINGS_CHANGED = 0x08,
    BTRC_EVT_NOW_PLAYING_CONTENT_CHANGED = 0x09,
    BTRC_EVT_AVAL_PLAYER_CHANGE = 0x0a,
    BTRC_EVT_ADDR_PLAYER_CHANGE = 0x0b,
    BTRC_EVT_UIDS_CHANGED = 0x0c,
    BTRC_EVT_VOL_CHANGED = 0x0d,
} btrc_event_id_t;

typedef enum {
    BTRC_NOTIFICATION_TYPE_INTERIM = 0,
    BTRC_NOTIFICATION_TYPE_CHANGED = 1,
} btrc_notification_type_t;

typedef enum {
    BTRC_PLAYER_ATTR_EQUALIZER = 0x01,
    BTRC_PLAYER_ATTR_REPEAT = 0x02,
    BTRC_PLAYER_ATTR_SHUFFLE = 0x03,
    BTRC_PLAYER_ATTR_SCAN = 0x04,
} btrc_player_attr_t;

typedef enum {
    BTRC_MEDIA_ATTR_TITLE = 0x01,
    BTRC_MEDIA_ATTR_ARTIST = 0x02,
    BTRC_MEDIA_ATTR_ALBUM = 0x03,
    BTRC_MEDIA_ATTR_TRACK_NUM = 0x04,
    BTRC_MEDIA_ATTR_NUM_TRACKS = 0x05,
    BTRC_MEDIA_ATTR_GENRE = 0x06,
    BTRC_MEDIA_ATTR_PLAYING_TIME = 0x07,
} btrc_media_attr_t;

typedef enum {
    BTRC_PLAYER_VAL_OFF_REPEAT = 0x01,
    BTRC_PLAYER_VAL_SINGLE_REPEAT = 0x02,
    BTRC_PLAYER_VAL_ALL_REPEAT = 0x03,
    BTRC_PLAYER_VAL_GROUP_REPEAT = 0x04
} btrc_player_repeat_val_t;

typedef enum {
    BTRC_PLAYER_VAL_OFF_SHUFFLE = 0x01,
    BTRC_PLAYER_VAL_ALL_SHUFFLE = 0x02,
    BTRC_PLAYER_VAL_GROUP_SHUFFLE = 0x03
} btrc_player_shuffle_val_t;

typedef enum {
    BTRC_STS_BAD_CMD        = 0x00, 
    BTRC_STS_BAD_PARAM      = 0x01, 
    BTRC_STS_NOT_FOUND      = 0x02, 
    BTRC_STS_INTERNAL_ERR   = 0x03, 
    BTRC_STS_NO_ERROR       = 0x04, 
    BTRC_STS_UID_CHANGED    = 0x05, 
    BTRC_STS_RESERVED       = 0x06, 
    BTRC_STS_INV_DIRN       = 0x07, 
    BTRC_STS_INV_DIRECTORY  = 0x08, 
    BTRC_STS_INV_ITEM       = 0x09, 
    BTRC_STS_INV_SCOPE      = 0x0a, 
    BTRC_STS_INV_RANGE      = 0x0b, 
    BTRC_STS_DIRECTORY      = 0x0c, 
    BTRC_STS_MEDIA_IN_USE   = 0x0d, 
    BTRC_STS_PLAY_LIST_FULL = 0x0e, 
    BTRC_STS_SRCH_NOT_SPRTD = 0x0f, 
    BTRC_STS_SRCH_IN_PROG   = 0x10, 
    BTRC_STS_INV_PLAYER     = 0x11, 
    BTRC_STS_PLAY_NOT_BROW  = 0x12, 
    BTRC_STS_PLAY_NOT_ADDR  = 0x13, 
    BTRC_STS_INV_RESULTS    = 0x14, 
    BTRC_STS_NO_AVBL_PLAY   = 0x15, 
    BTRC_STS_ADDR_PLAY_CHGD = 0x16, 
} btrc_status_t;

typedef struct {
    uint16_t player_id;
    uint16_t uid_counter;
} btrc_addr_player_changed_t;

typedef struct {
    uint8_t num_attr;
    uint8_t attr_ids[BTRC_MAX_APP_SETTINGS];
    uint8_t attr_values[BTRC_MAX_APP_SETTINGS];
} btrc_player_settings_t;

typedef struct {
    uint8_t   val;
    uint16_t  charset_id;
    uint16_t  str_len;
    uint8_t   *p_str;
} btrc_player_app_ext_attr_val_t;

typedef struct {
    uint8_t   attr_id;
    uint16_t  charset_id;
    uint16_t  str_len;
    uint8_t   *p_str;
    uint8_t   num_val;
    btrc_player_app_ext_attr_val_t ext_attr_val[BTRC_MAX_APP_ATTR_SIZE];
} btrc_player_app_ext_attr_t;

typedef struct {
    uint8_t attr_id;
    uint8_t num_val;
    uint8_t attr_val[BTRC_MAX_APP_ATTR_SIZE];
} btrc_player_app_attr_t;

typedef struct {
    uint32_t start_item;
    uint32_t end_item;
    uint32_t size;
    uint32_t attrs[BTRC_MAX_ELEM_ATTR_SIZE];
    uint8_t  attr_count;
} btrc_getfolderitem_t;

typedef struct {
    uint16_t type;
    uint16_t uid_counter;
} btrc_uids_changed_t;

typedef struct {
    uint16_t type;
} btrc_now_playing_changed_t;

typedef union
{
    btrc_play_status_t play_status;
    btrc_uid_t track; 
    uint32_t song_pos;
    uint16_t uid_counter;
    btrc_player_settings_t player_setting;
    btrc_addr_player_changed_t addr_player_changed;
    btrc_uids_changed_t uids_changed;
    btrc_now_playing_changed_t now_playing_changed;
} btrc_register_notification_t;

typedef struct {
    uint8_t id; 
    uint8_t text[BTRC_MAX_ATTR_STR_LEN];
} btrc_player_setting_text_t;

typedef struct {
    uint32_t attr_id;
    uint8_t text[BTRC_MAX_ATTR_STR_LEN];
} btrc_element_attr_val_t;

typedef struct {
    uint16_t  player_id;
    uint8_t   major_type;
    uint32_t  sub_type;
    uint8_t   play_status;
    uint8_t   features[BTRC_FEATURE_BIT_MASK_SIZE];
    uint16_t  charset_id;
    uint8_t   name[BTRC_MAX_ATTR_STR_LEN];
} btrc_item_player_t;

typedef struct {
    uint8_t   uid[BTRC_UID_SIZE];
    uint8_t   type;
    uint8_t   playable;
    uint16_t  charset_id;
    uint8_t   name[BTRC_MAX_ATTR_STR_LEN];
} btrc_item_folder_t;

typedef struct {
    uint8_t  uid[BTRC_UID_SIZE];
    uint8_t  type;
    uint16_t charset_id;
    uint8_t  name[BTRC_MAX_ATTR_STR_LEN];
    int      num_attrs;
    btrc_element_attr_val_t* p_attrs;
} btrc_item_media_t;

typedef struct {
    uint8_t item_type;
    union
    {
        btrc_item_player_t player;
        btrc_item_folder_t folder;
        btrc_item_media_t  media;
    };
} btrc_folder_items_t;

typedef struct {
    uint16_t  str_len;
    uint8_t   p_str[BTRC_MAX_ATTR_STR_LEN];
} btrc_br_folder_name_t;


typedef void (* btrc_remote_features_callback)(RawAddress *bd_addr,
                                                      btrc_remote_features_t features);


typedef void (* btrc_get_play_status_callback)(RawAddress *bd_addr);


typedef void (* btrc_list_player_app_attr_callback)(RawAddress *bd_addr);


typedef void (* btrc_list_player_app_values_callback)(btrc_player_attr_t attr_id,
    RawAddress *bd_addr);




typedef void (* btrc_get_player_app_value_callback) (uint8_t num_attr,
    btrc_player_attr_t *p_attrs, RawAddress *bd_addr);




typedef void (* btrc_get_player_app_attrs_text_callback) (uint8_t num_attr,
    btrc_player_attr_t *p_attrs, RawAddress *bd_addr);




typedef void (* btrc_get_player_app_values_text_callback) (uint8_t attr_id, uint8_t num_val,
    uint8_t *p_vals, RawAddress *bd_addr);


typedef void (* btrc_set_player_app_value_callback) (btrc_player_settings_t *p_vals,
    RawAddress *bd_addr);




typedef void (* btrc_get_element_attr_callback) (uint8_t num_attr, btrc_media_attr_t *p_attrs,
    RawAddress *bd_addr);




typedef void (* btrc_register_notification_callback) (btrc_event_id_t event_id, uint32_t param,
    RawAddress *bd_addr);





typedef void (* btrc_volume_change_callback) (uint8_t volume, uint8_t ctype, RawAddress *bd_addr);


typedef void (* btrc_passthrough_cmd_callback) (int id, int key_state, RawAddress *bd_addr);


typedef void (* btrc_set_addressed_player_callback) (uint16_t player_id, RawAddress *bd_addr);


typedef void (* btrc_set_browsed_player_callback) (uint16_t player_id, RawAddress *bd_addr);




typedef void (* btrc_get_folder_items_callback) (uint8_t scope, uint32_t start_item,
              uint32_t end_item, uint8_t num_attr, uint32_t *p_attr_ids, RawAddress *bd_addr);


typedef void (* btrc_change_path_callback) (uint8_t direction,
                uint8_t* folder_uid, RawAddress *bd_addr);




typedef void (* btrc_get_item_attr_callback) (uint8_t scope, uint8_t* uid, uint16_t uid_counter,
                uint8_t num_attr, btrc_media_attr_t *p_attrs, RawAddress *bd_addr);


typedef void (* btrc_play_item_callback) (uint8_t scope,
                uint16_t uid_counter, uint8_t* uid, RawAddress *bd_addr);


typedef void (* btrc_get_total_num_of_items_callback) (uint8_t scope, RawAddress *bd_addr);


typedef void (* btrc_search_callback) (uint16_t charset_id,
                uint16_t str_len, uint8_t* p_str, RawAddress *bd_addr);


typedef void (* btrc_add_to_now_playing_callback) (uint8_t scope,
                uint8_t* uid, uint16_t  uid_counter, RawAddress *bd_addr);


typedef struct {
    
    size_t      size;
    btrc_remote_features_callback               remote_features_cb;
    btrc_get_play_status_callback               get_play_status_cb;
    btrc_list_player_app_attr_callback          list_player_app_attr_cb;
    btrc_list_player_app_values_callback        list_player_app_values_cb;
    btrc_get_player_app_value_callback          get_player_app_value_cb;
    btrc_get_player_app_attrs_text_callback     get_player_app_attrs_text_cb;
    btrc_get_player_app_values_text_callback    get_player_app_values_text_cb;
    btrc_set_player_app_value_callback          set_player_app_value_cb;
    btrc_get_element_attr_callback              get_element_attr_cb;
    btrc_register_notification_callback         register_notification_cb;
    btrc_volume_change_callback                 volume_change_cb;
    btrc_passthrough_cmd_callback               passthrough_cmd_cb;
    btrc_set_addressed_player_callback          set_addressed_player_cb;
    btrc_set_browsed_player_callback            set_browsed_player_cb;
    btrc_get_folder_items_callback              get_folder_items_cb;
    btrc_change_path_callback                   change_path_cb;
    btrc_get_item_attr_callback                 get_item_attr_cb;
    btrc_play_item_callback                     play_item_cb;
    btrc_get_total_num_of_items_callback        get_total_num_of_items_cb;
    btrc_search_callback                        search_cb;
    btrc_add_to_now_playing_callback            add_to_now_playing_cb;
} btrc_callbacks_t;


typedef struct {

    
    size_t          size;
    


    bt_status_t (*init)( btrc_callbacks_t* callbacks );

    




    bt_status_t (*get_play_status_rsp)( RawAddress *bd_addr, btrc_play_status_t play_status,
        uint32_t song_len, uint32_t song_pos);

    


    bt_status_t (*list_player_app_attr_rsp)( RawAddress *bd_addr, int num_attr,
        btrc_player_attr_t *p_attrs);

    


    bt_status_t (*list_player_app_value_rsp)( RawAddress *bd_addr, int num_val, uint8_t *p_vals);

    
    bt_status_t (*get_player_app_value_rsp)( RawAddress *bd_addr, btrc_player_settings_t *p_vals);

    


    bt_status_t (*get_player_app_attr_text_rsp)( RawAddress *bd_addr, int num_attr,
        btrc_player_setting_text_t *p_attrs);

    


    bt_status_t (*get_player_app_value_text_rsp)( RawAddress *bd_addr, int num_val,
        btrc_player_setting_text_t *p_vals);

    


    bt_status_t (*get_element_attr_rsp)( RawAddress *bd_addr, uint8_t num_attr,
        btrc_element_attr_val_t *p_attrs);

    


    bt_status_t (*set_player_app_value_rsp)(RawAddress *bd_addr, btrc_status_t rsp_status);

    




    bt_status_t (*register_notification_rsp)(btrc_event_id_t event_id,
                                             btrc_notification_type_t type,
                                             btrc_register_notification_t *p_param);

    

    




    bt_status_t (*set_volume)(uint8_t volume);

    
    bt_status_t (*set_addressed_player_rsp)(RawAddress *bd_addr, btrc_status_t rsp_status);

    
    bt_status_t (*set_browsed_player_rsp)(RawAddress *bd_addr, btrc_status_t rsp_status,
        uint32_t num_items, uint16_t charset_id, uint8_t folder_depth,
        btrc_br_folder_name_t *p_folders);

    
     bt_status_t (*get_folder_items_list_rsp)(RawAddress *bd_addr, btrc_status_t rsp_status,
        uint16_t uid_counter, uint8_t num_items, btrc_folder_items_t *p_items);

    
    bt_status_t (*change_path_rsp)(RawAddress *bd_addr, btrc_status_t rsp_status,
        uint32_t num_items);

    


    bt_status_t (*get_item_attr_rsp)(RawAddress *bd_addr, btrc_status_t rsp_status,
        uint8_t num_attr, btrc_element_attr_val_t *p_attrs);

    
    bt_status_t (*play_item_rsp)(RawAddress *bd_addr, btrc_status_t rsp_status);

    
    bt_status_t (*get_total_num_of_items_rsp)(RawAddress *bd_addr, btrc_status_t rsp_status,
        uint32_t uid_counter, uint32_t num_items);

    
    bt_status_t (*search_rsp)(RawAddress *bd_addr, btrc_status_t rsp_status, uint32_t uid_counter,
        uint32_t num_items);

    
    bt_status_t (*add_to_now_playing_rsp)(RawAddress *bd_addr, btrc_status_t rsp_status);

    
    void  (*cleanup)( void );
} btrc_interface_t;

typedef void (* btrc_passthrough_rsp_callback) (RawAddress *bd_addr, int id, int key_state);

typedef void (* btrc_groupnavigation_rsp_callback) (int id, int key_state);

typedef void (* btrc_connection_state_callback) (
    bool rc_connect, bool bt_connect, RawAddress *bd_addr);

typedef void (* btrc_ctrl_getrcfeatures_callback) (RawAddress *bd_addr, int features);

typedef void (* btrc_ctrl_setabsvol_cmd_callback) (RawAddress *bd_addr, uint8_t abs_vol, uint8_t label);

typedef void (* btrc_ctrl_registernotification_abs_vol_callback) (RawAddress *bd_addr, uint8_t label);

typedef void (* btrc_ctrl_setplayerapplicationsetting_rsp_callback) (RawAddress *bd_addr,
                                                                          uint8_t accepted);

typedef void (* btrc_ctrl_playerapplicationsetting_callback)(RawAddress *bd_addr,
                                                                 uint8_t num_attr,
                                                                 btrc_player_app_attr_t *app_attrs,
                                                                 uint8_t num_ext_attr,
                                                                 btrc_player_app_ext_attr_t *ext_attrs);

typedef void (* btrc_ctrl_playerapplicationsetting_changed_callback)(RawAddress *bd_addr,
                                                                          btrc_player_settings_t *p_vals);

typedef void (* btrc_ctrl_track_changed_callback)(RawAddress *bd_addr, uint8_t num_attr,
                                                     btrc_element_attr_val_t *p_attrs);

typedef void (* btrc_ctrl_play_position_changed_callback)(RawAddress *bd_addr,
                                                              uint32_t song_len, uint32_t song_pos);

typedef void (* btrc_ctrl_play_status_changed_callback)(RawAddress *bd_addr,
                                                            btrc_play_status_t play_status);

typedef void (* btrc_ctrl_get_folder_items_callback )(RawAddress *bd_addr,
                                                            btrc_status_t status,
                                                            const btrc_folder_items_t *folder_items,
                                                            uint8_t count);

typedef void (* btrc_ctrl_change_path_callback)(RawAddress *bd_addr, uint8_t count);

typedef void (* btrc_ctrl_set_browsed_player_callback )(
    RawAddress *bd_addr, uint8_t num_items, uint8_t depth);
typedef void (* btrc_ctrl_set_addressed_player_callback)(RawAddress *bd_addr, uint8_t status);

typedef struct {
    
    size_t      size;
    btrc_passthrough_rsp_callback                               passthrough_rsp_cb;
    btrc_groupnavigation_rsp_callback                           groupnavigation_rsp_cb;
    btrc_connection_state_callback                              connection_state_cb;
    btrc_ctrl_getrcfeatures_callback                            getrcfeatures_cb;
    btrc_ctrl_setplayerapplicationsetting_rsp_callback          setplayerappsetting_rsp_cb;
    btrc_ctrl_playerapplicationsetting_callback                 playerapplicationsetting_cb;
    btrc_ctrl_playerapplicationsetting_changed_callback         playerapplicationsetting_changed_cb;
    btrc_ctrl_setabsvol_cmd_callback                            setabsvol_cmd_cb;
    btrc_ctrl_registernotification_abs_vol_callback             registernotification_absvol_cb;
    btrc_ctrl_track_changed_callback                            track_changed_cb;
    btrc_ctrl_play_position_changed_callback                    play_position_changed_cb;
    btrc_ctrl_play_status_changed_callback                      play_status_changed_cb;
    btrc_ctrl_get_folder_items_callback                         get_folder_items_cb;
    btrc_ctrl_change_path_callback                              change_folder_path_cb;
    btrc_ctrl_set_browsed_player_callback                       set_browsed_player_cb;
    btrc_ctrl_set_addressed_player_callback                     set_addressed_player_cb;
} btrc_ctrl_callbacks_t;


typedef struct {

    
    size_t          size;
    


    bt_status_t (*init)( btrc_ctrl_callbacks_t* callbacks );

    
    bt_status_t (*send_pass_through_cmd) (RawAddress *bd_addr, uint8_t key_code,
            uint8_t key_state );

    
    bt_status_t (*send_group_navigation_cmd) (RawAddress *bd_addr, uint8_t key_code,
            uint8_t key_state );

    
    bt_status_t (*set_player_app_setting_cmd) (RawAddress *bd_addr, uint8_t num_attrib,
            uint8_t* attrib_ids, uint8_t* attrib_vals);

    
    bt_status_t (*play_item_cmd) (
        RawAddress *bd_addr, uint8_t scope, uint8_t *uid, uint16_t uid_counter);

    
    bt_status_t (*get_playback_state_cmd) (RawAddress *bd_addr);

    
    bt_status_t (*get_now_playing_list_cmd) (RawAddress *bd_addr, uint8_t start, uint8_t items);

    
    bt_status_t (*get_folder_list_cmd) (RawAddress *bd_addr, uint8_t start, uint8_t items);

    
    bt_status_t (*get_player_list_cmd) (RawAddress *bd_addr, uint8_t start, uint8_t items);

    
    bt_status_t (*change_folder_path_cmd) (RawAddress *bd_addr, uint8_t direction, uint8_t * uid);

    
    bt_status_t (*set_browsed_player_cmd) (RawAddress *bd_addr, uint16_t player_id);

    
    bt_status_t (*set_addressed_player_cmd) (RawAddress *bd_addr, uint16_t player_id);

    
    bt_status_t (*set_volume_rsp) (RawAddress *bd_addr, uint8_t abs_vol, uint8_t label);

    
    bt_status_t (*register_abs_vol_rsp) (RawAddress *bd_addr, btrc_notification_type_t rsp_type,
            uint8_t abs_vol, uint8_t label);

    
    void  (*cleanup)( void );
} btrc_ctrl_interface_t;

__END_DECLS

#endif 
