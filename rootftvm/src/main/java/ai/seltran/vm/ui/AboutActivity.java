package ai.seltran.vm.ui;

import android.app.AlertDialog;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.view.MenuItem;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.ActionBar;
import androidx.appcompat.app.AppCompatActivity;

import java.util.Calendar;

import ai.seltran.vm.R;
import ai.seltran.vm.utils.RomManager;

public class AboutActivity extends AppCompatActivity {

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_about);

        TextView versionView = findViewById(R.id.aboutVersion);
        versionView.setText(getVersionText());

        TextView copyrightView = findViewById(R.id.aboutCopyright);
        copyrightView.setText(getString(R.string.copy_right, Calendar.getInstance().get(Calendar.YEAR)));

        findViewById(R.id.aboutLicenses).setOnClickListener(v ->
                new AlertDialog.Builder(this)
                        .setTitle(R.string.notices_title)
                        .setMessage(R.string.about_license_body)
                        .setPositiveButton(android.R.string.ok, null)
                        .show());

        ActionBar actionBar = getSupportActionBar();
        if (actionBar != null) {
            actionBar.setDisplayHomeAsUpEnabled(true);
            actionBar.setTitle(R.string.about_btn);
        }
    }

    private String getVersionText() {
        String versionName = "unknown";
        try {
            PackageInfo packageInfo = getPackageManager().getPackageInfo(getPackageName(), 0);
            versionName = packageInfo.versionName;
        } catch (PackageManager.NameNotFoundException ignored) {
        }
        RomManager.RomInfo info = RomManager.getCurrentRomInfo(this);
        if (info != null && info.code > 0) {
            versionName = versionName + "-" + info.code;
        }
        return versionName;
    }

    @Override
    public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            onBackPressed();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }
}
