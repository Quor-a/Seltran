package ai.seltran.vm;

import androidx.core.content.FileProvider;

/**
 * rootft 手机的独立 FileProvider 子类。
 * 目的只有一个：manifest 合并时，主 App 已有 androidx.core.content.FileProvider
 * （authorities = com.seltran.fileprovider），library 再声明同名 class 会冲突。
 * 换成自己的子类后两个 provider 可并存，各自用不同的 authorities。
 */
public class RootftFileProvider extends FileProvider {
}
