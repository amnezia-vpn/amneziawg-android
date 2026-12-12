/*
 * Copyright © 2013 The Android Open Source Project
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */
package org.amnezia.awg.widget

import android.content.Context
import android.os.Parcelable
import android.util.AttributeSet
import com.google.android.material.materialswitch.MaterialSwitch

/**
 * A switch that asks before it changes, so a tunnel can be brought up or down
 * without the thumb jumping ahead of the actual state.
 *
 * A click disables the view and hands the request to the listener; the switch
 * stays disabled until the state it represents is set through
 * [setCheckedInternal]. That is safe only because whoever handles the request
 * is expected to report the resulting state back. When the state ends up
 * unchanged - the user cancelled the VPN permission dialog, the tunnel was
 * already down, the request failed - the enablement has to be restored
 * explicitly, otherwise the switch is left grey and cannot be used again. The
 * data binding only calls [setCheckedInternal] when the bound value changes, so
 * an unchanged state would never arrive; hence [revertChecked].
 */
class ToggleSwitch @JvmOverloads constructor(context: Context, attrs: AttributeSet? = null) : MaterialSwitch(context, attrs) {
    private var isRestoringState = false
    private var listener: OnBeforeCheckedChangeListener? = null

    override fun onRestoreInstanceState(state: Parcelable) {
        isRestoringState = true
        super.onRestoreInstanceState(state)
        isRestoringState = false
    }

    override fun setChecked(checked: Boolean) {
        if (checked == isChecked) return
        if (isRestoringState || listener == null) {
            super.setChecked(checked)
            return
        }
        isEnabled = false
        listener!!.onBeforeCheckedChanged(this, checked)
    }

    fun setCheckedInternal(checked: Boolean) {
        super.setChecked(checked)
        isEnabled = true
    }

    /**
     * Put the switch back the way it was and make it usable again.
     *
     * Called when the change a click asked for did not happen, so the control
     * does not stay disabled waiting for a state change that will never come.
     */
    fun revertChecked() {
        isEnabled = true
    }

    fun setOnBeforeCheckedChangeListener(listener: OnBeforeCheckedChangeListener?) {
        this.listener = listener
    }

    interface OnBeforeCheckedChangeListener {
        fun onBeforeCheckedChanged(toggleSwitch: ToggleSwitch?, checked: Boolean)
    }
}
