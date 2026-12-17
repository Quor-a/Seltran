















#ifndef ANDROID_INCLUDE_BT_AV_H
#define ANDROID_INCLUDE_BT_AV_H

#include <vector>

#include <hardware/bluetooth.h>

__BEGIN_DECLS


typedef enum {
    BTAV_CONNECTION_STATE_DISCONNECTED = 0,
    BTAV_CONNECTION_STATE_CONNECTING,
    BTAV_CONNECTION_STATE_CONNECTED,
    BTAV_CONNECTION_STATE_DISCONNECTING
} btav_connection_state_t;


typedef enum {
    BTAV_AUDIO_STATE_REMOTE_SUSPEND = 0,
    BTAV_AUDIO_STATE_STOPPED,
    BTAV_AUDIO_STATE_STARTED,
} btav_audio_state_t;






typedef enum {
  BTAV_A2DP_CODEC_INDEX_SOURCE_MIN = 0,

  
  
  
  BTAV_A2DP_CODEC_INDEX_SOURCE_SBC = 0,
  BTAV_A2DP_CODEC_INDEX_SOURCE_AAC,
  BTAV_A2DP_CODEC_INDEX_SOURCE_APTX,
  BTAV_A2DP_CODEC_INDEX_SOURCE_APTX_HD,
  BTAV_A2DP_CODEC_INDEX_SOURCE_LDAC,

  BTAV_A2DP_CODEC_INDEX_SOURCE_MAX,

  BTAV_A2DP_CODEC_INDEX_SINK_MIN = BTAV_A2DP_CODEC_INDEX_SOURCE_MAX,

  
  BTAV_A2DP_CODEC_INDEX_SINK_SBC = BTAV_A2DP_CODEC_INDEX_SINK_MIN,

  BTAV_A2DP_CODEC_INDEX_SINK_MAX,

  BTAV_A2DP_CODEC_INDEX_MIN = BTAV_A2DP_CODEC_INDEX_SOURCE_MIN,
  BTAV_A2DP_CODEC_INDEX_MAX = BTAV_A2DP_CODEC_INDEX_SINK_MAX
} btav_a2dp_codec_index_t;

typedef enum {
  
  
  
  BTAV_A2DP_CODEC_PRIORITY_DISABLED = -1,

  
  BTAV_A2DP_CODEC_PRIORITY_DEFAULT = 0,

  
  BTAV_A2DP_CODEC_PRIORITY_HIGHEST = 1000 * 1000
} btav_a2dp_codec_priority_t;

typedef enum {
  BTAV_A2DP_CODEC_SAMPLE_RATE_NONE   = 0x0,
  BTAV_A2DP_CODEC_SAMPLE_RATE_44100  = 0x1 << 0,
  BTAV_A2DP_CODEC_SAMPLE_RATE_48000  = 0x1 << 1,
  BTAV_A2DP_CODEC_SAMPLE_RATE_88200  = 0x1 << 2,
  BTAV_A2DP_CODEC_SAMPLE_RATE_96000  = 0x1 << 3,
  BTAV_A2DP_CODEC_SAMPLE_RATE_176400 = 0x1 << 4,
  BTAV_A2DP_CODEC_SAMPLE_RATE_192000 = 0x1 << 5
} btav_a2dp_codec_sample_rate_t;

typedef enum {
  BTAV_A2DP_CODEC_BITS_PER_SAMPLE_NONE = 0x0,
  BTAV_A2DP_CODEC_BITS_PER_SAMPLE_16   = 0x1 << 0,
  BTAV_A2DP_CODEC_BITS_PER_SAMPLE_24   = 0x1 << 1,
  BTAV_A2DP_CODEC_BITS_PER_SAMPLE_32   = 0x1 << 2
} btav_a2dp_codec_bits_per_sample_t;

typedef enum {
  BTAV_A2DP_CODEC_CHANNEL_MODE_NONE   = 0x0,
  BTAV_A2DP_CODEC_CHANNEL_MODE_MONO   = 0x1 << 0,
  BTAV_A2DP_CODEC_CHANNEL_MODE_STEREO = 0x1 << 1,
  BTAV_A2DP_CODEC_CHANNEL_MODE_DUAL_CHANNEL = 0x1 << 2
} btav_a2dp_codec_channel_mode_t;








typedef struct {
  btav_a2dp_codec_index_t codec_type;
  btav_a2dp_codec_priority_t codec_priority; 
                                
                                
                                
  btav_a2dp_codec_sample_rate_t sample_rate;
  btav_a2dp_codec_bits_per_sample_t bits_per_sample;
  btav_a2dp_codec_channel_mode_t channel_mode;
  int64_t codec_specific_1;     
  int64_t codec_specific_2;     
  int64_t codec_specific_3;     
  int64_t codec_specific_4;     
} btav_a2dp_codec_config_t;




typedef void (* btav_connection_state_callback)(btav_connection_state_t state,
                                                    RawAddress *bd_addr);




typedef void (* btav_audio_state_callback)(btav_audio_state_t state,
                                               RawAddress *bd_addr);




typedef void (* btav_audio_source_config_callback)(
    btav_a2dp_codec_config_t codec_config,
    std::vector<btav_a2dp_codec_config_t> codecs_local_capabilities,
    std::vector<btav_a2dp_codec_config_t> codecs_selectable_capabilities);






typedef void (* btav_audio_sink_config_callback)(RawAddress *bd_addr,
                                                 uint32_t sample_rate,
                                                 uint8_t channel_count);


typedef struct {
    
    size_t      size;
    btav_connection_state_callback  connection_state_cb;
    btav_audio_state_callback audio_state_cb;
    btav_audio_source_config_callback audio_config_cb;
} btav_source_callbacks_t;


typedef struct {
    
    size_t      size;
    btav_connection_state_callback  connection_state_cb;
    btav_audio_state_callback audio_state_cb;
    btav_audio_sink_config_callback audio_config_cb;
} btav_sink_callbacks_t;














typedef struct {

    
    size_t          size;
    


    bt_status_t (*init)(btav_source_callbacks_t* callbacks,
                std::vector<btav_a2dp_codec_config_t> codec_priorities);

    
    bt_status_t (*connect)( RawAddress *bd_addr );

    
    bt_status_t (*disconnect)( RawAddress *bd_addr );

    
    bt_status_t (*config_codec)(std::vector<btav_a2dp_codec_config_t> codec_preferences);

    
    void  (*cleanup)( void );

} btav_source_interface_t;



typedef struct {

    
    size_t          size;
    


    bt_status_t (*init)( btav_sink_callbacks_t* callbacks );

    
    bt_status_t (*connect)( RawAddress *bd_addr );

    
    bt_status_t (*disconnect)( RawAddress *bd_addr );

    
    void  (*cleanup)( void );

    
    void  (*set_audio_focus_state)( int focus_state );

    
    void  (*set_audio_track_gain)( float gain );
} btav_sink_interface_t;

__END_DECLS

#endif 
