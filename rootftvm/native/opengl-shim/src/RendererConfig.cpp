
#include "RendererConfig.h"
#include "log.h"

#include "OpenGLESDispatch/EGLDispatch.h"

#include <stdio.h>
#include <string.h>

namespace {
const GLuint kConfigAttributes[] = {
    EGL_DEPTH_SIZE,       
    EGL_STENCIL_SIZE,     
    EGL_RENDERABLE_TYPE,  
    EGL_SURFACE_TYPE,     
    EGL_CONFIG_ID,        
    EGL_BUFFER_SIZE, EGL_ALPHA_SIZE, EGL_BLUE_SIZE, EGL_GREEN_SIZE,
    EGL_RED_SIZE, EGL_CONFIG_CAVEAT, EGL_LEVEL, EGL_MAX_PBUFFER_HEIGHT,
    EGL_MAX_PBUFFER_PIXELS, EGL_MAX_PBUFFER_WIDTH, EGL_NATIVE_RENDERABLE,
    EGL_NATIVE_VISUAL_ID, EGL_NATIVE_VISUAL_TYPE, EGL_SAMPLES,
    EGL_SAMPLE_BUFFERS, EGL_TRANSPARENT_TYPE, EGL_TRANSPARENT_BLUE_VALUE,
    EGL_TRANSPARENT_GREEN_VALUE, EGL_TRANSPARENT_RED_VALUE,
    EGL_BIND_TO_TEXTURE_RGB, EGL_BIND_TO_TEXTURE_RGBA, EGL_MIN_SWAP_INTERVAL,
    EGL_MAX_SWAP_INTERVAL, EGL_LUMINANCE_SIZE, EGL_ALPHA_MASK_SIZE,
    EGL_COLOR_BUFFER_TYPE,
    EGL_CONFORMANT};

const size_t kConfigAttributesLen =
    sizeof(kConfigAttributes) / sizeof(kConfigAttributes[0]);

bool isCompatibleHostConfig(EGLConfig config, EGLDisplay display) {
  EGLint surfaceType;
  s_egl.eglGetConfigAttrib(display, config, EGL_SURFACE_TYPE, &surfaceType);
  if (!(surfaceType & EGL_PBUFFER_BIT)) {
    return false;
  }

  EGLint redSize = 0, greenSize = 0, blueSize = 0;
  s_egl.eglGetConfigAttrib(display, config, EGL_RED_SIZE, &redSize);
  s_egl.eglGetConfigAttrib(display, config, EGL_GREEN_SIZE, &greenSize);
  s_egl.eglGetConfigAttrib(display, config, EGL_BLUE_SIZE, &blueSize);

  if (!redSize || !greenSize || !blueSize) {
    return false;
  }

  return true;
}
}  

RendererConfig::~RendererConfig() { delete[] mAttribValues; }

RendererConfig::RendererConfig(EGLConfig hostConfig, EGLDisplay hostDisplay)
    : mEglConfig(hostConfig), mAttribValues(NULL) {
  mAttribValues = new GLint[kConfigAttributesLen];
  for (size_t i = 0; i < kConfigAttributesLen; ++i) {
    mAttribValues[i] = 0;
    s_egl.eglGetConfigAttrib(hostDisplay, hostConfig, kConfigAttributes[i],
                             &mAttribValues[i]);

    if (kConfigAttributes[i] == EGL_SURFACE_TYPE) {
      mAttribValues[i] |= EGL_WINDOW_BIT;
    }
  }
}

RendererConfigList::RendererConfigList(EGLDisplay display)
    : mCount(0), mConfigs(NULL), mDisplay(display) {
  if (display == EGL_NO_DISPLAY) {
    ERROR("Invalid display value %p (EGL_NO_DISPLAY)", reinterpret_cast<void*>(display));
    return;
  }

  EGLint numHostConfigs = 0;
  if (!s_egl.eglGetConfigs(display, NULL, 0, &numHostConfigs)) {
    ERROR("Could not get number of host EGL config");
    return;
  }
  EGLConfig* hostConfigs = new EGLConfig[numHostConfigs];
  s_egl.eglGetConfigs(display, hostConfigs, numHostConfigs, &numHostConfigs);

  mConfigs = new RendererConfig*[numHostConfigs];
  for (EGLint i = 0; i < numHostConfigs; ++i) {
    if (!isCompatibleHostConfig(hostConfigs[i], display)) {
      continue;
    }
    mConfigs[mCount] = new RendererConfig(hostConfigs[i], display);
    mCount++;
  }

  delete[] hostConfigs;
}

RendererConfigList::~RendererConfigList() {
  for (int n = 0; n < mCount; ++n) {
    delete mConfigs[n];
  }
  delete[] mConfigs;
}

int RendererConfigList::chooseConfig(const EGLint* attribs, EGLint* configs,
                                     EGLint configsSize) const {
  EGLint numHostConfigs = 0;
  if (!s_egl.eglGetConfigs(mDisplay, NULL, 0, &numHostConfigs)) {
    ERROR("Could not get number of host EGL configs");
    return 0;
  }

  EGLConfig* matchedConfigs = new EGLConfig[numHostConfigs];

  bool hasSurfaceType = false;
  bool mustReplaceSurfaceType = false;
  int numAttribs = 0;
  while (attribs[numAttribs] != EGL_NONE) {
    if (attribs[numAttribs] == EGL_SURFACE_TYPE) {
      hasSurfaceType = true;
      if (attribs[numAttribs + 1] != EGL_PBUFFER_BIT) {
        mustReplaceSurfaceType = true;
      }
    }
    numAttribs += 2;
  }

  EGLint* newAttribs = NULL;

  if (mustReplaceSurfaceType) {
    newAttribs = new GLint[numAttribs + 1];
    memcpy(newAttribs, attribs, numAttribs * sizeof(GLint));
    newAttribs[numAttribs] = EGL_NONE;
    for (int n = 0; n < numAttribs; n += 2) {
      if (newAttribs[n] == EGL_SURFACE_TYPE) {
        newAttribs[n + 1] = EGL_PBUFFER_BIT;
      }
    }
  } else if (!hasSurfaceType) {
    newAttribs = new GLint[numAttribs + 3];
    memcpy(newAttribs, attribs, numAttribs * sizeof(GLint));
    newAttribs[numAttribs] = EGL_SURFACE_TYPE;
    newAttribs[numAttribs + 1] = EGL_PBUFFER_BIT;
    newAttribs[numAttribs + 2] = EGL_NONE;
  }

  if (!s_egl.eglChooseConfig(mDisplay, newAttribs ? newAttribs : attribs,
                             matchedConfigs, numHostConfigs, &numHostConfigs)) {
    numHostConfigs = 0;
  }

  delete[] newAttribs;

  int result = 0;
  for (int n = 0; n < numHostConfigs; ++n) {
    if (configs && configsSize > 0 && result >= configsSize) {
      break;
    }
    if (!isCompatibleHostConfig(matchedConfigs[n], mDisplay)) {
      continue;
    }
    EGLint hostConfigId;
    s_egl.eglGetConfigAttrib(mDisplay, matchedConfigs[n], EGL_CONFIG_ID,
                             &hostConfigId);
    for (int k = 0; k < mCount; ++k) {
      int guestConfigId = mConfigs[k]->getConfigId();
      if (guestConfigId == hostConfigId) {
        if (configs && result < configsSize) {
          configs[result] = static_cast<uint32_t>(k);
        }
        result++;
        break;
      }
    }
  }

  if (result == 0) {
  }
  delete[] matchedConfigs;

  return result;
}

void RendererConfigList::getPackInfo(EGLint* numConfigs,
                                     EGLint* numAttributes) const {
  if (numConfigs) {
    *numConfigs = mCount;
  }
  if (numAttributes) {
    *numAttributes = static_cast<EGLint>(kConfigAttributesLen);
  }
}

EGLint RendererConfigList::packConfigs(GLuint bufferByteSize,
                                       GLuint* buffer) const {
  GLuint numAttribs = static_cast<GLuint>(kConfigAttributesLen);
  GLuint kGLuintSize = static_cast<GLuint>(sizeof(GLuint));
  GLuint neededByteSize = (mCount + 1) * numAttribs * kGLuintSize;
  if (!buffer || bufferByteSize < neededByteSize) {
    return -neededByteSize;
  }
  memcpy(buffer, kConfigAttributes, kConfigAttributesLen * kGLuintSize);

  for (int i = 0; i < mCount; ++i) {
    memcpy(buffer + (i + 1) * kConfigAttributesLen, mConfigs[i]->mAttribValues,
           kConfigAttributesLen * kGLuintSize);
  }
  return mCount;
}
