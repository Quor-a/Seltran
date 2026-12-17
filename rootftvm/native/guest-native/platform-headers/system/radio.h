















#ifndef ANDROID_RADIO_H
#define ANDROID_RADIO_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/cdefs.h>
#include <sys/types.h>


#define RADIO_NUM_BANDS_MAX     16
#define RADIO_NUM_SPACINGS_MAX  16
#define RADIO_STRING_LEN_MAX    128






typedef enum {
    RADIO_CLASS_AM_FM = 0,  
    RADIO_CLASS_SAT   = 1,  
    RADIO_CLASS_DT    = 2,  
} radio_class_t;


typedef enum {
    RADIO_BAND_AM     = 0,  
    RADIO_BAND_FM     = 1,  
    RADIO_BAND_FM_HD  = 2,  
    RADIO_BAND_AM_HD  = 3,  
} radio_band_t;


enum {
    RADIO_RDS_NONE   = 0x0,
    RADIO_RDS_WORLD  = 0x01,
    RADIO_RDS_US     = 0x02,
};
typedef unsigned int radio_rds_t;


enum {
    RADIO_DEEMPHASIS_50   = 0x1,
    RADIO_DEEMPHASIS_75   = 0x2,
};
typedef unsigned int radio_deemphasis_t;




typedef enum {
    RADIO_REGION_NONE  = -1,
    RADIO_REGION_ITU_1 = 0,
    RADIO_REGION_ITU_2 = 1,
    RADIO_REGION_OIRT  = 2,
    RADIO_REGION_JAPAN = 3,
    RADIO_REGION_KOREA = 4,
} radio_region_t;


typedef enum {
    RADIO_DIRECTION_UP,
    RADIO_DIRECTION_DOWN
} radio_direction_t;


typedef uint32_t radio_handle_t;


typedef struct radio_metadata radio_metadata_t;



typedef struct radio_hal_fm_band_config {
    radio_deemphasis_t  deemphasis; 
    bool                stereo;     
    radio_rds_t         rds;        
    bool                ta;         
    bool                af;         
    bool                ea;         
} radio_hal_fm_band_config_t;


typedef struct radio_hal_am_band_config {
    bool                stereo;     
} radio_hal_am_band_config_t;





typedef struct radio_hal_band_config {
    radio_band_t type;
    bool         antenna_connected;
    uint32_t     lower_limit;
    uint32_t     upper_limit;
    uint32_t     num_spacings;
    uint32_t     spacings[RADIO_NUM_SPACINGS_MAX];
    union {
        radio_hal_fm_band_config_t fm;
        radio_hal_am_band_config_t am;
    };
} radio_hal_band_config_t;


typedef struct radio_band_config {
    radio_region_t  region;
    radio_hal_band_config_t band;
} radio_band_config_t;







typedef struct radio_hal_properties {
    radio_class_t   class_id;   
    char            implementor[RADIO_STRING_LEN_MAX];  
    char            product[RADIO_STRING_LEN_MAX];  
    char            version[RADIO_STRING_LEN_MAX];  
    char            serial[RADIO_STRING_LEN_MAX];  
    uint32_t        num_tuners;     
    uint32_t        num_audio_sources; 
    bool            supports_capture; 
    uint32_t        num_bands;      
    radio_hal_band_config_t bands[RADIO_NUM_BANDS_MAX]; 
} radio_hal_properties_t;



typedef struct radio_properties {
    radio_handle_t      handle;
    radio_class_t       class_id;
    char                implementor[RADIO_STRING_LEN_MAX];
    char                product[RADIO_STRING_LEN_MAX];
    char                version[RADIO_STRING_LEN_MAX];
    char                serial[RADIO_STRING_LEN_MAX];
    uint32_t            num_tuners;
    uint32_t            num_audio_sources;
    bool                supports_capture;
    uint32_t            num_bands;
    radio_band_config_t bands[RADIO_NUM_BANDS_MAX];
} radio_properties_t;




typedef struct radio_program_info {
    uint32_t         channel;   
    uint32_t         sub_channel; 
    bool             tuned;     
    bool             stereo;    
    bool             digital;   
    uint32_t         signal_strength; 
                                
    __attribute__((aligned(8))) radio_metadata_t *metadata;
} radio_program_info_t;





enum {
    RADIO_EVENT_HW_FAILURE  = 0,  
    RADIO_EVENT_CONFIG      = 1,  
    RADIO_EVENT_ANTENNA     = 2,  
    RADIO_EVENT_TUNED       = 3,  
    RADIO_EVENT_METADATA    = 4,  
    RADIO_EVENT_TA          = 5,  
    RADIO_EVENT_AF_SWITCH   = 6,  
    RADIO_EVENT_EA          = 7,  
    
    RADIO_EVENT_CONTROL     = 100, 
    RADIO_EVENT_SERVER_DIED = 101, 
};
typedef unsigned int radio_event_type_t;


typedef struct radio_hal_event {
    radio_event_type_t  type;       
    int32_t             status;     
    union {
        
        bool                    on;
        radio_hal_band_config_t config; 
        radio_program_info_t    info;   
        radio_metadata_t        *metadata; 
    };
} radio_hal_event_t;


typedef struct radio_event {
    radio_event_type_t  type;
    int32_t             status;
    union {
        bool                    on;
        radio_band_config_t     config;
        radio_program_info_t    info;
                                
        __attribute__((aligned(8))) radio_metadata_t *metadata;
    };
} radio_event_t;


static inline
radio_rds_t radio_rds_for_region(bool rds, radio_region_t region) {
    if (!rds)
        return RADIO_RDS_NONE;
    switch(region) {
        case RADIO_REGION_ITU_1:
        case RADIO_REGION_OIRT:
        case RADIO_REGION_JAPAN:
        case RADIO_REGION_KOREA:
            return RADIO_RDS_WORLD;
        case RADIO_REGION_ITU_2:
            return RADIO_RDS_US;
        default:
            return RADIO_REGION_NONE;
    }
}

static inline
radio_deemphasis_t radio_demephasis_for_region(radio_region_t region) {
    switch(region) {
        case RADIO_REGION_KOREA:
        case RADIO_REGION_ITU_2:
            return RADIO_DEEMPHASIS_75;
        case RADIO_REGION_ITU_1:
        case RADIO_REGION_OIRT:
        case RADIO_REGION_JAPAN:
        default:
            return RADIO_DEEMPHASIS_50;
    }
}

#endif  
