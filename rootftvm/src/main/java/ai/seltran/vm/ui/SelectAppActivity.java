package ai.seltran.vm.ui;

import android.app.Activity;
import android.app.ProgressDialog;
import android.content.ClipData;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.ColorMatrix;
import android.graphics.ColorMatrixColorFilter;
import android.net.Uri;
import android.os.Bundle;
import android.os.SystemClock;
import android.text.TextUtils;
import android.util.Log;
import android.view.LayoutInflater;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.widget.BaseAdapter;
import android.widget.CheckBox;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.ActionBar;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.widget.SearchView;
import androidx.core.widget.CompoundButtonCompat;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import ai.seltran.vm.R;
import ai.seltran.vm.utils.AppKV;
import ai.seltran.vm.utils.CacheManager;
import ai.seltran.vm.utils.SeltranFileOps;
import ai.seltran.vm.utils.Installer;
import ai.seltran.vm.utils.LogEvents;
import ai.seltran.vm.utils.UIHelper;

public class SelectAppActivity extends AppCompatActivity {

    private static final String TAG = "SelectAppActivity";

    private static final int REQUEST_GET_FILE = 1;

    private static int TAG_KEY = R.id.create_app_list;

    private ListAppAdapter mAdapter;
    private final List<AppItem> mDisplayItems = new ArrayList<>();
    private final List<AppItem> mAllApps = new ArrayList<>();
    private AppItem mSelectItem;
    private TextView mEmptyView;

    private final Set<String> specifiedPackages = new HashSet<>();

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_createapp);

        ListView mListView = findViewById(R.id.create_app_list);
        mAdapter = new ListAppAdapter();
        mListView.setAdapter(mAdapter);
        mEmptyView = findViewById(R.id.empty_view);
        mListView.setEmptyView(mEmptyView);

        ImageButton mFloatButton = findViewById(R.id.create_app_from_external);

        mFloatButton.setOnClickListener((v) -> {
            Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
            intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
            intent.setType("application/vnd.android.package-archive");
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            try {
                startActivityForResult(intent, REQUEST_GET_FILE);
            } catch (Throwable ignored) {
                Toast.makeText(getApplicationContext(), "Error", Toast.LENGTH_SHORT).show();
            }
        });

        TextView createApp = findViewById(R.id.create_app_btn);
        createApp.setBackgroundResource(R.color.colorPrimary);
        createApp.setText(R.string.select_app_button);
        createApp.setOnClickListener((v) -> {

            Set<AppItem> selectedApps = new HashSet<>();
            for (AppItem displayItem : mDisplayItems) {
                if (displayItem.selected) {
                    selectedApps.add(displayItem);
                }
            }
            if (selectedApps.isEmpty()) {
                Toast.makeText(this, R.string.select_app_tips, Toast.LENGTH_SHORT).show();
                return;
            }

            selectComplete(selectedApps);
        });

        ActionBar actionBar = getSupportActionBar();

        if (actionBar != null) {
            actionBar.setDisplayHomeAsUpEnabled(true);

            actionBar.setTitle(R.string.create_app_activity);
        }

        Intent intent = getIntent();
        if (intent != null) {
            Uri data = intent.getData();
            if (data != null && TextUtils.equals(data.getScheme(), "package")) {
                String schemeSpecificPart = data.getSchemeSpecificPart();
                if (schemeSpecificPart != null) {
                    String[] split = schemeSpecificPart.split("\\|");
                    specifiedPackages.clear();
                    specifiedPackages.addAll(Arrays.asList(split));
                }
            }
        }

        if (true) {
            int size = specifiedPackages.size();
            if (size > 1) {
                specifiedPackages.clear();
            }
        }

        loadAsync();

    }

    private void selectComplete(Set<AppItem> pkgs) {

        if (pkgs.size() != 1) {

            Toast.makeText(getApplicationContext(), R.string.please_install_one_by_one, Toast.LENGTH_SHORT).show();
            return;
        }

        ProgressDialog progressDialog = UIHelper.getProgressDialog(this);
        progressDialog.setCancelable(false);
        progressDialog.show();

        for (AppItem pkg : pkgs) {
            List<File> apks = new ArrayList<>();
            ApplicationInfo applicationInfo = pkg.applicationInfo;

            String sourceDir = applicationInfo.sourceDir;
            apks.add(new File(sourceDir));

            String[] splitSourceDirs = applicationInfo.splitSourceDirs;
            if (splitSourceDirs != null) {
                for (String splitSourceDir : splitSourceDirs) {
                    apks.add(new File(splitSourceDir));
                }
            }

            startInstall(apks, progressDialog, false);
        }
    }

    @Override
    public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        switch (item.getItemId()) {
            case android.R.id.home:
                onBackPressed();
                return true;
        }
        return super.onOptionsItemSelected(item);
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        getMenuInflater().inflate(R.menu.search_menu, menu);
        MenuItem searchItem = menu.findItem(R.id.menu_search);

        SearchView searchView = (SearchView) searchItem.getActionView();

        searchView.setIconified(false);
        searchView.onActionViewExpanded();

        searchView.setInputType(EditorInfo.TYPE_CLASS_TEXT);

        searchView.setImeOptions(EditorInfo.IME_ACTION_SEARCH);

        searchView.setOnQueryTextListener(new SearchView.OnQueryTextListener() {

            @Override
            public boolean onQueryTextSubmit(String query) {
                return false;
            }

            @Override
            public boolean onQueryTextChange(String newText) {
                filterListByText(newText);
                return false;
            }
        });

        searchView.setOnCloseListener(() -> {
            mDisplayItems.clear();
            mDisplayItems.addAll(mAllApps);
            notifyDataSetChangedWithSort();
            return false;
        });

        setFilterMenuItem(menu, R.id.menu_not_show_system, AppKV.ADD_APP_NOT_SHOW_SYSTEM, true);
        setFilterMenuItem(menu, R.id.menu_not_show_32bit, AppKV.ADD_APP_NOT_SHOW_32BIT, true);

        return super.onCreateOptionsMenu(menu);
    }

    private MenuItem setFilterMenuItem(Menu menu, int id, String key, boolean defalutValue) {
        MenuItem menuItem = menu.findItem(id);
        menuItem.setChecked(AppKV.getBooleanConfig(getApplicationContext(), key, defalutValue));

        menuItem.setOnMenuItemClickListener(item -> {
            boolean checked = !item.isChecked();

            item.setChecked(checked);

            AppKV.setBooleanConfig(getApplicationContext(), key, checked);

            loadAsync();

            return true;
        });
        return menuItem;
    }

    private void filterListByText(String query) {
        if (TextUtils.isEmpty(query)) {
            mDisplayItems.clear();
            mDisplayItems.addAll(mAllApps);
            notifyDataSetChangedWithSort();
            return;
        }

        List<AppItem> newApps = new ArrayList<>();
        Set<CharSequence> pkgs = new HashSet<>();
        for (AppItem mAllApp : mAllApps) {
            pkgs.add(mAllApp.pkg);
        }

        for (AppItem appItem : mAllApps) {
            String name = appItem.name.toString().toLowerCase();
            String pkg = appItem.pkg.toString().toLowerCase();
            String queryLower = query.toLowerCase();
            if (name.contains(queryLower) || pkg.contains(queryLower)) {
                newApps.add(appItem);
            }
            if (appItem.selected && !pkgs.contains(appItem.pkg)) {
                newApps.add(appItem);
            }
        }
        mDisplayItems.clear();
        mDisplayItems.addAll(newApps);
        notifyDataSetChangedWithSort();
    }

    @Override
    public void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (!(requestCode == REQUEST_GET_FILE && resultCode == Activity.RESULT_OK)) {
            return;
        }

        if (data == null) {
            return;
        }

        ClipData clipData = data.getClipData();
        List<Uri> fileUris = new ArrayList<>();
        if (clipData == null) {

            fileUris.add(data.getData());
        } else {

            int itemCount = clipData.getItemCount();
            for (int i = 0; i < itemCount; i++) {
                ClipData.Item item = clipData.getItemAt(i);
                Uri uri = item.getUri();
                fileUris.add(uri);
            }
        }

        if (fileUris.isEmpty()) {
            Toast.makeText(getApplicationContext(), R.string.select_app_app_not_found, Toast.LENGTH_SHORT).show();
            return;

        }

        ProgressDialog dialog = UIHelper.getProgressDialog(this);
        dialog.setCancelable(false);
        dialog.show();

        UIHelper.GLOBAL_EXECUTOR.execute(() -> {
            try {
                List<File> files = copyFilesFromUri(fileUris);
                Log.i(TAG, "files copied: " + files);
                boolean allValid = Installer.checkFile(getApplicationContext(), files);
                if (!allValid) {
                    SeltranFileOps.deleteAll(files);
                    throw new RuntimeException("invalid apk file!");
                }
                runOnUiThread(() -> startInstall(files, dialog, false));
            } catch (Throwable t) {
                runOnUiThread(() -> {
                    String message = t.getMessage() != null ? t.getMessage() : t.toString();
                    Toast.makeText(getApplicationContext(),
                            getResources().getString(R.string.install_failed_reason, message),
                            Toast.LENGTH_SHORT).show();
                    dialog.dismiss();
                    finish();
                });
            }
        });

    }

    private List<File> copyFilesFromUri(List<Uri> fileUris) {
        List<File> files = new ArrayList<>();
        ContentResolver contentResolver = getContentResolver();
        for (Uri uri : fileUris) {
            long now = System.currentTimeMillis();
            File tmpFile = new File(getCacheDir(), now + ".apk");
            Log.i(TAG, "copyFilesFromUri temp file: " + tmpFile);
            try (InputStream inputStream = contentResolver.openInputStream(uri); OutputStream os = new FileOutputStream(tmpFile)) {
                byte[] buffer = new byte[1024];
                int count;
                while ((count = inputStream.read(buffer)) > 0) {
                    os.write(buffer, 0, count);
                }
            } catch (IOException e) {
                LogEvents.trackError(e);
                continue;
            }

            files.add(tmpFile);
        }
        return files;
    }

    private void startInstall(List<File> result, ProgressDialog dialog, boolean cleanFile) {
        Installer.installAsync(getApplicationContext(), result, new Installer.InstallResult() {
            @Override
            public void onSuccess(List<File> files) {
                if (cleanFile) {
                    SeltranFileOps.deleteAll(files);
                }

                runOnUiThread(() -> {
                    Toast.makeText(getApplicationContext(), R.string.install_success, Toast.LENGTH_SHORT).show();
                    dialog.dismiss();
                    finish();
                });
            }

            @Override
            public void onFail(List<File> files, String msg) {
                if (cleanFile) {
                    SeltranFileOps.deleteAll(files);
                }

                runOnUiThread(() -> {
                    Toast.makeText(getApplicationContext(), getResources().getString(R.string.install_failed_reason, msg), Toast.LENGTH_SHORT).show();
                    dialog.dismiss();
                    finish();
                });
            }
        });
    }

    private void loadAsync() {

        mEmptyView.setText(null);

        mDisplayItems.clear();

        ProgressDialog progressDialog = UIHelper.getNumberProgressDialog(this);
        UIHelper.show(progressDialog);

        boolean specified = specifiedPackages.size() > 0;
        AtomicBoolean specifiedFound = new AtomicBoolean(false);

        long start = SystemClock.elapsedRealtime();
        UIHelper.GLOBAL_EXECUTOR.execute(() -> {
            List<AppItem> appItems = new ArrayList<>();
            int appCount = 0;
            try {
                PackageManager packageManager = getPackageManager();
                if (packageManager != null) {
                    List<ApplicationInfo> apps = packageManager.getInstalledApplications(PackageManager.GET_META_DATA);
                    appCount = apps.size();
                    runOnUiThread(() -> {
                        progressDialog.setMax(apps.size());
                        progressDialog.setProgress(0);
                    });

                    int mask = ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP;
                    PackageInfo sys = packageManager.getPackageInfo(
                            "android", PackageManager.GET_SIGNATURES);

                    boolean directlyAdd = true;

                    boolean noSystemApps = AppKV.getBooleanConfig(getApplicationContext(), AppKV.ADD_APP_NOT_SHOW_SYSTEM, true);
                    boolean no32BitApps = AppKV.getBooleanConfig(getApplicationContext(), AppKV.ADD_APP_NOT_SHOW_32BIT, true);

                    for (ApplicationInfo app : apps) {
                        runOnUiThread(() -> progressDialog.incrementProgressBy(1));

                        if (TextUtils.equals(getPackageName(), app.packageName)) {
                            continue;
                        }

                        boolean isSystemApp = (app.flags & mask) != 0 || isSystemApp(packageManager, app.packageName, sys);
                        if (isSystemApp) {
                            if (!directlyAdd) {
                                continue;
                            }
                            if (noSystemApps && !specified) {
                                continue;
                            }
                        }

                        if (no32BitApps) {
                            if (!UIHelper.isAppSupport64bit(app)) {
                                continue;
                            }
                        }

                        AppItem appItem = new AppItem();
                        appItem.applicationInfo = app;
                        appItem.name = CacheManager.getLabel(getApplicationContext(), app, packageManager);
                        appItem.pkg = app.packageName;
                        appItem.selected = false;
                        if (specifiedPackages.contains(app.packageName)) {
                            appItem.selected = true;
                            specifiedFound.set(true);
                        }
                        appItems.add(appItem);
                    }
                }
            } catch (Throwable t) {
                LogEvents.trackError(t);
            }

            final int totalApps = appCount;
            final List<AppItem> result = appItems;
            runOnUiThread(() -> {
                if (totalApps == 0) {
                    mEmptyView.setText(R.string.create_app_no_apps);
                } else if (result.isEmpty()) {
                    mEmptyView.setText(R.string.create_app_all_apps_added);
                }
                mAllApps.clear();
                mAllApps.addAll(result);
                mDisplayItems.clear();
                mDisplayItems.addAll(result);
                notifyDataSetChangedWithSort();
                if (specified && !specifiedFound.get()) {
                    Toast.makeText(getApplicationContext(), R.string.select_app_app_not_found, Toast.LENGTH_SHORT).show();
                }
                UIHelper.dismiss(progressDialog);
                Log.i(TAG, "app list loaded in " + (SystemClock.elapsedRealtime() - start) + "ms");
            });
        });
    }

    private void notifyDataSetChangedWithSort() {
        Collections.sort(mDisplayItems, (o1, o2) -> {
            int w1 = o1.selected ? 1 : 0;
            int w2 = o2.selected ? 1 : 0;
            return w2 - w1;
        });

        mAdapter.notifyDataSetChanged();
    }

    private class ListAppAdapter extends BaseAdapter implements View.OnClickListener {

        ColorMatrixColorFilter colorFilter;

        ListAppAdapter() {
            ColorMatrix matrix = new ColorMatrix();
            matrix.setSaturation(0);
            colorFilter = new ColorMatrixColorFilter(matrix);
        }

        @Override
        public int getCount() {
            return mDisplayItems.size();
        }

        @Override
        public AppItem getItem(int position) {
            return mDisplayItems.get(position);
        }

        @Override
        public long getItemId(int position) {
            return 0;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {

            ViewHolder holder;
            if (convertView == null) {
                holder = new ViewHolder(SelectAppActivity.this, parent);
                convertView = holder.root;
                convertView.setTag(holder);
            } else {
                holder = (ViewHolder) convertView.getTag();
            }

            AppItem item = getItem(position);

            holder.icon.setColorFilter(colorFilter);

            int[][] states = {{android.R.attr.state_checked}, {}};
            int[] colors = {getResources().getColor(R.color.colorPrimary),
                    getResources().getColor(android.R.color.tab_indicator_text)};
            CompoundButtonCompat.setButtonTintList(holder.checkBox, new ColorStateList(states, colors));

            holder.icon.setImageDrawable(item.applicationInfo.loadIcon(getPackageManager()));
            holder.label.setText(item.name);
            String pkg = String.format(Locale.US, "%s [ API %d %s]", item.pkg, item.applicationInfo.targetSdkVersion,
                    item.applicationInfo.splitPublicSourceDirs != null ? "S" : "");

            holder.pkg.setText(pkg);

            holder.checkBox.setChecked(item.selected);
            holder.checkBox.setTag(TAG_KEY, position);
            holder.root.setTag(TAG_KEY, position);
            holder.root.setOnClickListener(this);
            holder.checkBox.setOnClickListener(this);

            return convertView;
        }

        @Override
        public void onClick(View v) {
            Object tag = v.getTag(TAG_KEY);
            if (!(tag instanceof Integer)) {
                return;
            }
            int position = (int) tag;

            mSelectItem = mDisplayItems.get(position);

            boolean is64Bit = UIHelper.isApk64(mSelectItem.applicationInfo.sourceDir);

            if (!is64Bit) {

                Toast.makeText(getApplicationContext(), R.string.unsupported_for_32bit_app, Toast.LENGTH_SHORT).show();
                return;
            }

            for (int i = 0; i < mDisplayItems.size(); i++) {
                mDisplayItems.get(i).selected = position == i;
            }

            notifyDataSetChanged();
        }
    }

    static class ViewHolder {
        ImageView icon;
        TextView label;
        TextView pkg;
        CheckBox checkBox;

        View root;

        ViewHolder(Context context, ViewGroup parent) {
            root = LayoutInflater.from(context).inflate(R.layout.item_create_app, parent, false);
            icon = root.findViewById(R.id.item_app_icon);
            label = root.findViewById(R.id.item_app_name);
            pkg = root.findViewById(R.id.item_app_package);
            checkBox = root.findViewById(R.id.item_checkbox);
        }

    }

    private static class AppItem {
        private ApplicationInfo applicationInfo;
        private CharSequence name;
        private CharSequence pkg;
        private boolean selected;
    }

    public static boolean isSystemApp(PackageManager packageManager, String packageName, PackageInfo sys) {
        try {

            PackageInfo targetPkgInfo = packageManager.getPackageInfo(
                    packageName, PackageManager.GET_SIGNATURES);

            return (targetPkgInfo != null && targetPkgInfo.signatures != null && sys.signatures[0]
                    .equals(targetPkgInfo.signatures[0]));
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    public static boolean isSystemApp(Context context, String packageName) {

        if (context == null || packageName == null) {
            return false;
        }

        try {
            PackageManager packageManager = context.getPackageManager();
            PackageInfo sys = packageManager.getPackageInfo(
                    "android", PackageManager.GET_SIGNATURES);
            return isSystemApp(packageManager, packageName, sys);
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }
}
