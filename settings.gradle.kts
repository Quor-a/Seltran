pluginManagement {
    repositories {
        // 阿里云镜像必须放最前：本机直连 Maven Central / Google 会超时
        maven { url = uri("https://maven.aliyun.com/repository/gradle-plugin") }
        maven { url = uri("https://maven.aliyun.com/repository/public") }
        maven { url = uri("https://maven.aliyun.com/repository/google") }
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        maven { url = uri("https://maven.aliyun.com/repository/public") }
        maven { url = uri("https://maven.aliyun.com/repository/google") }
        google()
        mavenCentral()
    }
}
rootProject.name = "Seltran"
include(":app")
include(":showerclient")
include(":kaleidobox")
// rootft 手机：SeltranVM b102 作为 library module 并入主 App（源码在 rootftvm/）。
include(":rootftvm")
