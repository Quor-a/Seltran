















#ifndef ANDROID_HARDWARE_KEYMASTER_0_H
#define ANDROID_HARDWARE_KEYMASTER_0_H

#include <hardware/keymaster_common.h>

__BEGIN_DECLS




struct keymaster0_device {
    





    struct hw_device_t common;

    



    uint32_t client_version;

    


    uint32_t flags;

    void* context;

    





    int (*generate_keypair)(const struct keymaster0_device* dev,
            const keymaster_keypair_t key_type, const void* key_params,
            uint8_t** key_blob, size_t* key_blob_length);

    







    int (*import_keypair)(const struct keymaster0_device* dev,
            const uint8_t* key, const size_t key_length,
            uint8_t** key_blob, size_t* key_blob_length);

    






    int (*get_keypair_public)(const struct keymaster0_device* dev,
            const uint8_t* key_blob, const size_t key_blob_length,
            uint8_t** x509_data, size_t* x509_data_length);

    







    int (*delete_keypair)(const struct keymaster0_device* dev,
            const uint8_t* key_blob, const size_t key_blob_length);

    








    int (*delete_all)(const struct keymaster0_device* dev);

    





    int (*sign_data)(const struct keymaster0_device* dev,
            const void* signing_params,
            const uint8_t* key_blob, const size_t key_blob_length,
            const uint8_t* data, const size_t data_length,
            uint8_t** signed_data, size_t* signed_data_length);

    





    int (*verify_data)(const struct keymaster0_device* dev,
            const void* signing_params,
            const uint8_t* key_blob, const size_t key_blob_length,
            const uint8_t* signed_data, const size_t signed_data_length,
            const uint8_t* signature, const size_t signature_length);
};
typedef struct keymaster0_device keymaster0_device_t;




static inline int keymaster0_open(const struct hw_module_t* module,
        keymaster0_device_t** device)
{
    int rc = module->methods->open(module, KEYSTORE_KEYMASTER,
            TO_HW_DEVICE_T_OPEN(device));

    return rc;
}

static inline int keymaster0_close(keymaster0_device_t* device)
{
    return device->common.close(&device->common);
}

__END_DECLS

#endif  
