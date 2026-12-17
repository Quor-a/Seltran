















#ifndef CONTEXT_HUB_H
#define CONTEXT_HUB_H

#include <stdint.h>
#include <sys/cdefs.h>
#include <sys/types.h>

#include <hardware/hardware.h>




















__BEGIN_DECLS



#define CONTEXT_HUB_HEADER_MAJOR_VERSION          1
#define CONTEXT_HUB_HEADER_MINOR_VERSION          1
#define CONTEXT_HUB_DEVICE_API_VERSION \
     HARDWARE_DEVICE_API_VERSION(CONTEXT_HUB_HEADER_MAJOR_VERSION, \
                                 CONTEXT_HUB_HEADER_MINOR_VERSION)

#define CONTEXT_HUB_DEVICE_API_VERSION_1_0  HARDWARE_DEVICE_API_VERSION(1, 0)
#define CONTEXT_HUB_DEVICE_API_VERSION_1_1  HARDWARE_DEVICE_API_VERSION(1, 1)




#define CONTEXT_HUB_MODULE_ID         "context_hub"




#define CONTEXT_HUB_HARDWARE_POLL     "ctxt_poll"




#define HUB_MEM_TYPE_MAIN             0
#define HUB_MEM_TYPE_SECONDARY        1
#define HUB_MEM_TYPE_TCM              2


#define HUB_MEM_TYPE_FIRST_VENDOR     0x80000000ul

#define NANOAPP_VENDORS_ALL           0xFFFFFFFFFF000000ULL
#define NANOAPP_VENDOR_ALL_APPS       0x0000000000FFFFFFULL

#define NANOAPP_VENDOR(name) \
    (((uint64_t)(name)[0] << 56) | \
    ((uint64_t)(name)[1] << 48) | \
    ((uint64_t)(name)[2] << 40) | \
    ((uint64_t)(name)[3] << 32) | \
    ((uint64_t)(name)[4] << 24))




#define NANO_APP_ID(vendor, seq_id) \
	(((uint64_t)(vendor) & NANOAPP_VENDORS_ALL) | ((uint64_t)(seq_id) & NANOAPP_VENDOR_ALL_APPS))

struct hub_app_name_t {
    uint64_t id;
};




#define HUB_MEM_TYPE_BOOTLOADER       0xfffffffful
#define HUB_MEM_TYPE_OS               0xfffffffeul
#define HUB_MEM_TYPE_EEDATA           0xfffffffdul
#define HUB_MEM_TYPE_RAM              0xfffffffcul




#define MEM_FLAG_READ  0x1  
#define MEM_FLAG_WRITE 0x2  
#define MEM_FLAG_EXEC  0x4  




struct mem_range_t {
    uint32_t total_bytes;
    uint32_t free_bytes;
    uint32_t type;        
    uint32_t mem_flags;   
};

#define NANOAPP_SIGNED_FLAG    0x1
#define NANOAPP_ENCRYPTED_FLAG 0x2
#define NANOAPP_MAGIC (((uint32_t)'N' <<  0) | ((uint32_t)'A' <<  8) | ((uint32_t)'N' << 16) | ((uint32_t)'O' << 24))


struct nano_app_binary_t {
    uint32_t header_version;       
    uint32_t magic;                
    struct hub_app_name_t app_id;  
    uint32_t app_version;          
    uint32_t flags;                
    uint64_t hw_hub_type;          

    
    
    
    
    uint8_t target_chre_api_major_version;
    uint8_t target_chre_api_minor_version;

    uint8_t reserved[6];           
    uint8_t custom_binary[0];      
} __attribute__((packed));

struct hub_app_info {
    struct hub_app_name_t app_name;
    uint32_t version;
    uint32_t num_mem_ranges;
    struct mem_range_t mem_usage[2]; 
};







typedef enum {
    CONTEXT_SENSOR_RESERVED,             
    CONTEXT_SENSOR_ACCELEROMETER,        
    CONTEXT_SENSOR_GYROSCOPE,            
    CONTEXT_SENSOR_MAGNETOMETER,         
    CONTEXT_SENSOR_BAROMETER,            
    CONTEXT_SENSOR_PROXIMITY_SENSOR,     
    CONTEXT_SENSOR_AMBIENT_LIGHT_SENSOR, 

    CONTEXT_SENSOR_GPS = 0x100,          
    
    CONTEXT_SENSOR_WIFI = 0x200,         
    
    CONTEXT_SENSOR_AUDIO = 0x300,        
    
    CONTEXT_SENSOR_CAMERA = 0x400,       
    
    CONTEXT_SENSOR_BLE = 0x500,          

    CONTEXT_SENSOR_MAX = 0xffffffff,     
} context_sensor_e;




#define CONTEXT_HUB_TYPE_PRIVATE_SENSOR_BASE 0x10000




struct physical_sensor_description_t {
    uint32_t sensor_type;           
    const char *type_string;        
    const char *name;               
    const char *vendor;             
    uint32_t version;               
    uint32_t fifo_reserved_count;   
                                    
                                    
                                    
                                    
                                    
    uint32_t fifo_max_count;        
    uint64_t min_delay_ms;          
                                    
    uint64_t max_delay_ms;          
                                    
    float peak_power_mw;            
                                    
};

struct connected_sensor_t {
    uint32_t sensor_id;             

    
    union {
        struct physical_sensor_description_t physical_sensor;
    };
};

struct hub_message_t {
    struct hub_app_name_t app_name; 
    uint32_t message_type;
    uint32_t message_len;
    const void *message;
};








struct context_hub_t {
    const char *name;                
    const char *vendor;              
    const char *toolchain;           
    uint32_t platform_version;       
    uint32_t toolchain_version;      
    uint32_t hub_id;                 

    float peak_mips;                 
    float stopped_power_draw_mw;     
    float sleep_power_draw_mw;       
    float peak_power_draw_mw;        

    const struct connected_sensor_t *connected_sensors; 
    uint32_t num_connected_sensors;  

    const struct hub_app_name_t os_app_name; 
    uint32_t max_supported_msg_len;  
                                     
};





struct status_response_t {
    int32_t result; 
};

struct apps_enable_request_t {
    struct hub_app_name_t app_name;
};

struct apps_disable_request_t {
    struct hub_app_name_t app_name;
};

struct load_app_request_t {
    struct nano_app_binary_t app_binary;
};

struct unload_app_request_t {
    struct hub_app_name_t app_name;
};

struct query_apps_request_t {
    struct hub_app_name_t app_name;
};




















































































































typedef enum {
    CONTEXT_HUB_APPS_ENABLE  = 1, 
    CONTEXT_HUB_APPS_DISABLE = 2, 
    CONTEXT_HUB_LOAD_APP     = 3, 
    CONTEXT_HUB_UNLOAD_APP   = 4, 
    CONTEXT_HUB_QUERY_APPS   = 5, 
    CONTEXT_HUB_QUERY_MEMORY = 6, 
    CONTEXT_HUB_OS_REBOOT    = 7, 
} hub_messages_e;

#define CONTEXT_HUB_TYPE_PRIVATE_MSG_BASE 0x00400





typedef int context_hub_callback(uint32_t hub_id, const struct hub_message_t *rxed_msg, void *cookie);







struct context_hub_module_t {
    struct hw_module_t common;

    





    int (*get_hubs)(struct context_hub_module_t* module, const struct context_hub_t ** list);

    




    int (*subscribe_messages)(uint32_t hub_id, context_hub_callback cbk, void *cookie);

    



    int (*send_message)(uint32_t hub_id, const struct hub_message_t *msg);

};

__END_DECLS

#endif  
