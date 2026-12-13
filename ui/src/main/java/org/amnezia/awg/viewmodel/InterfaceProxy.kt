/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */
package org.amnezia.awg.viewmodel

import android.os.Parcel
import android.os.Parcelable
import androidx.databinding.BaseObservable
import androidx.databinding.Bindable
import androidx.databinding.ObservableArrayList
import androidx.databinding.ObservableList
import org.amnezia.awg.BR
import org.amnezia.awg.config.Attribute
import org.amnezia.awg.config.BadConfigException
import org.amnezia.awg.config.Interface
import org.amnezia.awg.crypto.Key
import org.amnezia.awg.crypto.KeyFormatException
import org.amnezia.awg.crypto.KeyPair
import java.util.Optional

class InterfaceProxy : BaseObservable, Parcelable {
    @get:Bindable
    val excludedApplications: ObservableList<String> = ObservableArrayList()

    @get:Bindable
    val includedApplications: ObservableList<String> = ObservableArrayList()

    @get:Bindable
    var addresses: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.addresses)
        }

    @get:Bindable
    var dnsServers: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.dnsServers)
        }

    @get:Bindable
    var listenPort: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.listenPort)
        }

    @get:Bindable
    var mtu: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.mtu)
        }

    @get:Bindable
    var junkPacketCount: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.junkPacketCount)
        }

    @get:Bindable
    var junkPacketMinSize: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.junkPacketMinSize)
        }

    @get:Bindable
    var junkPacketMaxSize: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.junkPacketMaxSize)
        }

    @get:Bindable
    var initPacketJunkSize: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.initPacketJunkSize)
        }

    @get:Bindable
    var responsePacketJunkSize: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.responsePacketJunkSize)
        }

    @get:Bindable
    var cookieReplyPacketJunkSize: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.cookieReplyPacketJunkSize)
        }

    @get:Bindable
    var transportPacketJunkSize: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.transportPacketJunkSize)
        }

    @get:Bindable
    var initPacketMagicHeader: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.initPacketMagicHeader)
        }

    @get:Bindable
    var responsePacketMagicHeader: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.responsePacketMagicHeader)
        }

    @get:Bindable
    var underloadPacketMagicHeader: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.underloadPacketMagicHeader)
        }

    @get:Bindable
    var transportPacketMagicHeader: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.transportPacketMagicHeader)
        }

    @get:Bindable
    var specialJunkI1: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.specialJunkI1)
        }

    /**
     * The host name to impersonate: a bare domain, entered without a scheme.
     *
     * It is not a config field of its own. [resolve] writes it into I1 as the
     * `<quic sni=...>` tag and [init] reads it back out of that tag, so a
     * config imported with the tag shows the name here and a name typed here
     * produces the tag an official client would carry.
     */
    @get:Bindable
    var fakeSni: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.fakeSni)
        }

    @get:Bindable
    var specialJunkI2: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.specialJunkI2)
        }

    @get:Bindable
    var specialJunkI3: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.specialJunkI3)
        }

    @get:Bindable
    var specialJunkI4: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.specialJunkI4)
        }

    @get:Bindable
    var specialJunkI5: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.specialJunkI5)
        }

    @get:Bindable
    var headerProtectionKey: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.headerProtectionKey)
        }

    @get:Bindable
    var contentPaddingAddition: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.contentPaddingAddition)
        }

    @get:Bindable
    var rekeyAfterTime: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.rekeyAfterTime)
        }

    @get:Bindable
    var rekeyTimeout: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.rekeyTimeout)
        }

    @get:Bindable
    var rejectAfterTime: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.rejectAfterTime)
        }

    @get:Bindable
    var keepaliveTimeout: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.keepaliveTimeout)
        }

    @get:Bindable
    var maxHandshakeAttempts: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.maxHandshakeAttempts)
        }

    @get:Bindable
    var randomTrailers: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.randomTrailers)
        }

    @get:Bindable
    var disableCookies: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.disableCookies)
        }

    /** "Режим TCP-over-UDP" - safe direction, carries TCP inside the tunnel's UDP datagrams. */
    @get:Bindable
    var tcpOverUdp: Boolean = false
        set(value) {
            field = value
            // The two modes are opposites; turning one on turns the other off.
            if (value) udpOverTcp = false
            notifyPropertyChanged(BR.tcpOverUdp)
        }

    /** "Режим UDP-over-TCP" - frames the tunnel inside TCP with Nagle disabled. */
    @get:Bindable
    var udpOverTcp: Boolean = false
        set(value) {
            field = value
            if (value) tcpOverUdp = false
            notifyPropertyChanged(BR.udpOverTcp)
        }

    @get:Bindable
    var privateKey: String = ""
        set(value) {
            field = value
            notifyPropertyChanged(BR.privateKey)
            notifyPropertyChanged(BR.publicKey)
        }

    @get:Bindable
    val publicKey: String
        get() = try {
            KeyPair(Key.fromBase64(privateKey)).publicKey.toBase64()
        } catch (ignored: KeyFormatException) {
            ""
        }

    private constructor(parcel: Parcel) {
        addresses = parcel.readString() ?: ""
        dnsServers = parcel.readString() ?: ""
        parcel.readStringList(excludedApplications)
        parcel.readStringList(includedApplications)
        listenPort = parcel.readString() ?: ""
        mtu = parcel.readString() ?: ""
        junkPacketCount = parcel.readString() ?: ""
        junkPacketMinSize = parcel.readString() ?: ""
        junkPacketMaxSize = parcel.readString() ?: ""
        initPacketJunkSize = parcel.readString() ?: ""
        responsePacketJunkSize = parcel.readString() ?: ""
        cookieReplyPacketJunkSize = parcel.readString() ?: ""
        transportPacketJunkSize = parcel.readString() ?: ""
        initPacketMagicHeader = parcel.readString() ?: ""
        responsePacketMagicHeader = parcel.readString() ?: ""
        underloadPacketMagicHeader = parcel.readString() ?: ""
        transportPacketMagicHeader = parcel.readString() ?: ""
        specialJunkI1 = parcel.readString() ?: ""
        fakeSni = parcel.readString() ?: ""
        specialJunkI2 = parcel.readString() ?: ""
        specialJunkI3 = parcel.readString() ?: ""
        specialJunkI4 = parcel.readString() ?: ""
        specialJunkI5 = parcel.readString() ?: ""
        headerProtectionKey = parcel.readString() ?: ""
        contentPaddingAddition = parcel.readString() ?: ""
        rekeyAfterTime = parcel.readString() ?: ""
        rekeyTimeout = parcel.readString() ?: ""
        rejectAfterTime = parcel.readString() ?: ""
        keepaliveTimeout = parcel.readString() ?: ""
        maxHandshakeAttempts = parcel.readString() ?: ""
        randomTrailers = parcel.readString() ?: ""
        disableCookies = parcel.readString() ?: ""
        tcpOverUdp = parcel.readInt() != 0
        udpOverTcp = parcel.readInt() != 0
        privateKey = parcel.readString() ?: ""
    }

    constructor(other: Interface) {
        addresses = Attribute.join(other.addresses)
        val dnsServerStrings = other.dnsServers.map { it.hostAddress }.plus(other.dnsSearchDomains)
        dnsServers = Attribute.join(dnsServerStrings)
        excludedApplications.addAll(other.excludedApplications)
        includedApplications.addAll(other.includedApplications)
        listenPort = other.listenPort.map { it.toString() }.orElse("")
        mtu = other.mtu.map { it.toString() }.orElse("")
        junkPacketCount = other.junkPacketCount.map { it.toString() }.orElse("")
        junkPacketMinSize = other.junkPacketMinSize.map { it.toString() }.orElse("")
        junkPacketMaxSize = other.junkPacketMaxSize.map { it.toString() }.orElse("")
        initPacketJunkSize = other.initPacketJunkSize.map { it.toString() }.orElse("")
        responsePacketJunkSize = other.responsePacketJunkSize.map { it.toString() }.orElse("")
        cookieReplyPacketJunkSize = other.cookieReplyPacketJunkSize.map { it.toString() }.orElse("")
        transportPacketJunkSize = other.transportPacketJunkSize.map { it.toString() }.orElse("")
        initPacketMagicHeader = other.initPacketMagicHeader.orElse("")
        responsePacketMagicHeader = other.responsePacketMagicHeader.orElse("")
        underloadPacketMagicHeader = other.underloadPacketMagicHeader.orElse("")
        transportPacketMagicHeader = other.transportPacketMagicHeader.orElse("")
        // I1 holds the tag that carries the name; lift it so the field shows
        // a name rather than the whole `<quic sni=...>` tag, and clear I1
        // itself so the two fields cannot disagree: `resolve` rebuilds the
        // tag from the name.
        val rawI1 = other.specialJunkI1.orElse("")
        fakeSni = parseFakeSniTag(rawI1).orElse("")
        specialJunkI1 = if (fakeSni.isEmpty()) rawI1 else ""
        specialJunkI2 = other.specialJunkI2.orElse("")
        specialJunkI3 = other.specialJunkI3.orElse("")
        specialJunkI4 = other.specialJunkI4.orElse("")
        specialJunkI5 = other.specialJunkI5.orElse("")
        headerProtectionKey = other.headerProtectionKey.map { it.toBase64() }.orElse("")
        contentPaddingAddition = other.contentPaddingAddition.orElse("")
        rekeyAfterTime = other.rekeyAfterTime.orElse("")
        rekeyTimeout = other.rekeyTimeout.orElse("")
        rejectAfterTime = other.rejectAfterTime.orElse("")
        keepaliveTimeout = other.keepaliveTimeout.orElse("")
        maxHandshakeAttempts = other.maxHandshakeAttempts.orElse("")
        randomTrailers = other.randomTrailers.orElse("")
        disableCookies = other.disableCookies.orElse("")
        tcpOverUdp = other.tcpOverUdp.map { isUapiOn(it) }.orElse(false)
        udpOverTcp = other.udpOverTcp.map { isUapiOn(it) }.orElse(false)
        val keyPair = other.keyPair
        privateKey = keyPair.privateKey.toBase64()
    }

    constructor()

    override fun describeContents() = 0

    fun generateKeyPair() {
        val keyPair = KeyPair()
        privateKey = keyPair.privateKey.toBase64()
        notifyPropertyChanged(BR.privateKey)
        notifyPropertyChanged(BR.publicKey)
    }

    @Throws(BadConfigException::class)
    fun resolve(): Interface {
        val builder = Interface.Builder()
        if (addresses.isNotEmpty()) builder.parseAddresses(addresses)
        if (dnsServers.isNotEmpty()) builder.parseDnsServers(dnsServers)
        if (excludedApplications.isNotEmpty()) builder.excludeApplications(excludedApplications)
        if (includedApplications.isNotEmpty()) builder.includeApplications(includedApplications)
        if (listenPort.isNotEmpty()) builder.parseListenPort(listenPort)
        if (mtu.isNotEmpty()) builder.parseMtu(mtu)
        if (junkPacketCount.isNotEmpty()) builder.parseJunkPacketCount(junkPacketCount)
        if (junkPacketMinSize.isNotEmpty()) builder.parseJunkPacketMinSize(junkPacketMinSize)
        if (junkPacketMaxSize.isNotEmpty()) builder.parseJunkPacketMaxSize(junkPacketMaxSize)
        if (initPacketJunkSize.isNotEmpty()) builder.parseInitPacketJunkSize(initPacketJunkSize)
        if (responsePacketJunkSize.isNotEmpty()) builder.parseResponsePacketJunkSize(responsePacketJunkSize)
        if (cookieReplyPacketJunkSize.isNotEmpty()) builder.parseCookieReplyPacketJunkSize(cookieReplyPacketJunkSize)
        if (transportPacketJunkSize.isNotEmpty()) builder.parseTransportPacketJunkSize(transportPacketJunkSize)
        if (initPacketMagicHeader.isNotEmpty()) builder.parseInitPacketMagicHeader(initPacketMagicHeader)
        if (responsePacketMagicHeader.isNotEmpty()) builder.parseResponsePacketMagicHeader(responsePacketMagicHeader)
        if (underloadPacketMagicHeader.isNotEmpty()) builder.parseUnderloadPacketMagicHeader(underloadPacketMagicHeader)
        if (transportPacketMagicHeader.isNotEmpty()) builder.parseTransportPacketMagicHeader(transportPacketMagicHeader)
        // The setting wins over I1 below: the builder folds it into I1 itself.
        if (fakeSni.isNotEmpty()) builder.parseFakeSni(fakeSni)
        if (specialJunkI1.isNotEmpty() && fakeSni.isEmpty()) builder.parseSpecialJunkI1(specialJunkI1)
        if (specialJunkI2.isNotEmpty()) builder.parseSpecialJunkI2(specialJunkI2)
        if (specialJunkI3.isNotEmpty()) builder.parseSpecialJunkI3(specialJunkI3)
        if (specialJunkI4.isNotEmpty()) builder.parseSpecialJunkI4(specialJunkI4)
        if (specialJunkI5.isNotEmpty()) builder.parseSpecialJunkI5(specialJunkI5)
        if (headerProtectionKey.isNotEmpty()) builder.parseHeaderProtectionKey(headerProtectionKey)
        if (contentPaddingAddition.isNotEmpty()) builder.parseContentPaddingAddition(contentPaddingAddition)
        if (rekeyAfterTime.isNotEmpty()) builder.parseRekeyAfterTime(rekeyAfterTime)
        if (rekeyTimeout.isNotEmpty()) builder.parseRekeyTimeout(rekeyTimeout)
        if (rejectAfterTime.isNotEmpty()) builder.parseRejectAfterTime(rejectAfterTime)
        if (keepaliveTimeout.isNotEmpty()) builder.parseKeepaliveTimeout(keepaliveTimeout)
        if (maxHandshakeAttempts.isNotEmpty()) builder.parseMaxHandshakeAttempts(maxHandshakeAttempts)
        if (randomTrailers.isNotEmpty()) builder.parseRandomTrailers(randomTrailers)
        if (disableCookies.isNotEmpty()) builder.parseDisableCookies(disableCookies)
        builder.parseTcpOverUdp(if (tcpOverUdp) "on" else "off")
        builder.parseUdpOverTcp(if (udpOverTcp) "on" else "off")
        if (privateKey.isNotEmpty()) builder.parsePrivateKey(privateKey)
        return builder.build()
    }

    /**
     * Extracts the name from an `I1 = <quic sni=NAME>` tag.
     *
     * An I1 holding anything else (a `<b 0x...>` blob, or a chain with other
     * tags) yields empty, and the field stays blank: the raw I1 keeps working
     * untouched, it just has no editable name.
     */
    private fun parseFakeSniTag(i1: String): Optional<String> {
        val match = FAKE_SNI_TAG.matchEntire(i1.trim()) ?: return Optional.empty()
        return Optional.of(match.groupValues[1])
    }

    /**
     * The config stores the transport switches as awg-quick style on/off strings
     * (also accepting 1/true/yes), while the UI binds them as Boolean toggles.
     */
    private fun isUapiOn(value: String): Boolean {
        return when (value.trim().lowercase()) {
            "on", "1", "true", "yes", "t" -> true
            else -> false
        }
    }

    override fun writeToParcel(dest: Parcel, flags: Int) {
        dest.writeString(addresses)
        dest.writeString(dnsServers)
        dest.writeStringList(excludedApplications)
        dest.writeStringList(includedApplications)
        dest.writeString(listenPort)
        dest.writeString(mtu)
        dest.writeString(junkPacketCount)
        dest.writeString(junkPacketMinSize)
        dest.writeString(junkPacketMaxSize)
        dest.writeString(initPacketJunkSize)
        dest.writeString(responsePacketJunkSize)
        dest.writeString(cookieReplyPacketJunkSize)
        dest.writeString(transportPacketJunkSize)
        dest.writeString(initPacketMagicHeader)
        dest.writeString(responsePacketMagicHeader)
        dest.writeString(underloadPacketMagicHeader)
        dest.writeString(transportPacketMagicHeader)
        dest.writeString(specialJunkI1)
        dest.writeString(fakeSni)
        dest.writeString(specialJunkI2)
        dest.writeString(specialJunkI3)
        dest.writeString(specialJunkI4)
        dest.writeString(specialJunkI5)
        dest.writeString(headerProtectionKey)
        dest.writeString(contentPaddingAddition)
        dest.writeString(rekeyAfterTime)
        dest.writeString(rekeyTimeout)
        dest.writeString(rejectAfterTime)
        dest.writeString(keepaliveTimeout)
        dest.writeString(maxHandshakeAttempts)
        dest.writeString(randomTrailers)
        dest.writeString(disableCookies)
        dest.writeInt(if (tcpOverUdp) 1 else 0)
        dest.writeInt(if (udpOverTcp) 1 else 0)
        dest.writeString(privateKey)
    }

    private class InterfaceProxyCreator : Parcelable.Creator<InterfaceProxy> {
        override fun createFromParcel(parcel: Parcel): InterfaceProxy {
            return InterfaceProxy(parcel)
        }

        override fun newArray(size: Int): Array<InterfaceProxy?> {
            return arrayOfNulls(size)
        }
    }

    companion object {
        @JvmField
        val CREATOR: Parcelable.Creator<InterfaceProxy> = InterfaceProxyCreator()

        /** `I1` written by the Fake-SNI setting; group 1 is the host name. */
        private val FAKE_SNI_TAG = Regex("""<quic\s+sni=([^\s>]+)\s*>""")
    }
}
