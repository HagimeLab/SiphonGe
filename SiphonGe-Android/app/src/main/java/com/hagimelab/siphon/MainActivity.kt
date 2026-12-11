package com.hagimelab.siphon

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

class MainActivity : ComponentActivity() {

    private var running by mutableStateOf(false)
    private var message by mutableStateOf("未连接")

    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == Activity.RESULT_OK) {
            startIntent(SiphonVpnService.ACTION_START)
        } else {
            message = "未授权 VPN"
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            SiphonTheme {
                Home(
                    running = running,
                    message = message,
                    onToggle = {
                        if (running) {
                            running = false
                            startIntent(SiphonVpnService.ACTION_STOP)
                            message = "已断开"
                        } else {
                            val prep = VpnService.prepare(this)
                            if (prep != null) consent.launch(prep)
                            else {
                                startIntent(SiphonVpnService.ACTION_START)
                                running = true
                                message = "连接中"
                            }
                        }
                    },
                )
            }
        }
    }

    private fun startIntent(action: String) {
        val i = Intent(this, SiphonVpnService::class.java).setAction(action)
        startForegroundService(i)
    }

    override fun onResume() {
        super.onResume()
        running = SiphonVpnService.running
        val err = SiphonVpnService.lastError
        if (err.isNotEmpty()) message = err
    }
}

@Composable
private fun SiphonTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = darkColorScheme(
            background = Color(0xFF0B0F16),
            surface = Color(0xFF121A26),
            primary = Color(0xFF38BDF8),
        ),
        content = content,
    )
}

@Composable
private fun Home(running: Boolean, message: String, onToggle: () -> Unit) {
    Surface(color = Color(0xFF0B0F16), modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier.fillMaxSize().padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text("SIPHONGE", style = MaterialTheme.typography.titleLarge, color = Color(0xFFE6EDF7))

            Box(
                modifier = Modifier
                    .padding(top = 28.dp)
                    .fillMaxWidth()
                    .background(Color(0xFF121A26), RoundedCornerShape(18.dp))
                    .padding(vertical = 36.dp),
                contentAlignment = Alignment.Center,
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(
                        if (running) "运行中" else "已停止",
                        style = MaterialTheme.typography.headlineSmall,
                        color = if (running) Color(0xFF34D399) else Color(0xFF7C8CA3),
                    )
                    Text(
                        message,
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFF7C8CA3),
                        modifier = Modifier.padding(top = 8.dp),
                    )
                }
            }

            Button(
                onClick = onToggle,
                modifier = Modifier.padding(top = 32.dp).fillMaxWidth().background(
                    Brush.horizontalGradient(listOf(Color(0xFF38BDF8), Color(0xFF22D3EE))),
                    RoundedCornerShape(14.dp),
                ),
                colors = ButtonDefaults.buttonColors(
                    containerColor = Color.Transparent,
                    contentColor = Color(0xFF06121A),
                ),
            ) {
                Text(if (running) "断开" else "连接", modifier = Modifier.padding(vertical = 6.dp))
            }

            Text(
                "内核：${bridge.Bridge.version()}",
                color = Color(0xFF4B5A70),
                style = MaterialTheme.typography.labelSmall,
                modifier = Modifier.padding(top = 40.dp),
            )
        }
    }
}
