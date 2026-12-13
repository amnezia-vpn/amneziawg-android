/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.config;

import org.amnezia.awg.config.BadConfigException.Location;
import org.amnezia.awg.config.BadConfigException.Reason;
import org.amnezia.awg.config.BadConfigException.Section;
import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.crypto.KeyFormatException;
import org.amnezia.awg.crypto.KeyPair;
import org.amnezia.awg.util.NonNullForAll;

import java.net.InetAddress;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import androidx.annotation.Nullable;

/**
 * Represents the configuration for an AmneziaWG interface (an [Interface] block). Interfaces must
 * have a private key (used to initialize a {@code KeyPair}), and may optionally have several other
 * attributes.
 * <p>
 * Instances of this class are immutable.
 */
@NonNullForAll
public final class Interface {
    private static final int MAX_UDP_PORT = 65535;
    private static final int MIN_UDP_PORT = 0;

    private final Set<InetNetwork> addresses;
    private final Set<InetAddress> dnsServers;
    private final Set<String> dnsSearchDomains;
    private final Set<String> excludedApplications;
    private final Set<String> includedApplications;
    private final KeyPair keyPair;
    private final Optional<Integer> listenPort;
    private final Optional<Integer> mtu;
    private final Optional<Integer> junkPacketCount;
    private final Optional<Integer> junkPacketMinSize;
    private final Optional<Integer> junkPacketMaxSize;
    private final Optional<Integer> initPacketJunkSize;
    private final Optional<Integer> responsePacketJunkSize;
    private final Optional<Integer> cookieReplyPacketJunkSize;
    private final Optional<Integer> transportPacketJunkSize;
    private final Optional<String> initPacketMagicHeader;
    private final Optional<String> responsePacketMagicHeader;
    private final Optional<String> underloadPacketMagicHeader;
    private final Optional<String> transportPacketMagicHeader;
    private final Optional<String> specialJunkI1;
    private final Optional<String> specialJunkI2;
    private final Optional<String> specialJunkI3;
    private final Optional<String> specialJunkI4;
    private final Optional<String> specialJunkI5;
    /**
     * A host name to impersonate: a bare domain that the engine turns into a
     * fake QUIC Initial carrying that SNI before every handshake.
     *
     * Never serialized as its own attribute. It is an input to the {@code I1}
     * value: {@code build()} lowers it to {@code I1 = <quic sni=NAME>}, which
     * is the tag the engine understands and the one an imported config
     * carries. Empty means "leave the junk packets alone".
     */
    private final Optional<String> fakeSni;
    private final Optional<Key> headerProtectionKey;
    private final Optional<String> contentPaddingAddition;
    private final Optional<String> rekeyAfterTime;
    private final Optional<String> rekeyTimeout;
    private final Optional<String> rejectAfterTime;
    private final Optional<String> keepaliveTimeout;
    private final Optional<String> maxHandshakeAttempts;
    private final Optional<String> randomTrailers;
    private final Optional<String> disableCookies;
    private final Optional<String> tcpOverUdp;
    private final Optional<String> udpOverTcp;

    private Interface(final Builder builder) {
        // Defensively copy to ensure immutability even if the Builder is reused.
        addresses = Collections.unmodifiableSet(new LinkedHashSet<>(builder.addresses));
        dnsServers = Collections.unmodifiableSet(new LinkedHashSet<>(builder.dnsServers));
        dnsSearchDomains = Collections.unmodifiableSet(new LinkedHashSet<>(builder.dnsSearchDomains));
        excludedApplications = Collections.unmodifiableSet(new LinkedHashSet<>(builder.excludedApplications));
        includedApplications = Collections.unmodifiableSet(new LinkedHashSet<>(builder.includedApplications));
        keyPair = Objects.requireNonNull(builder.keyPair, "Interfaces must have a private key");
        listenPort = builder.listenPort;
        mtu = builder.mtu;
        junkPacketCount = builder.junkPacketCount;
        junkPacketMinSize = builder.junkPacketMinSize;
        junkPacketMaxSize = builder.junkPacketMaxSize;
        initPacketJunkSize = builder.initPacketJunkSize;
        responsePacketJunkSize = builder.responsePacketJunkSize;
        cookieReplyPacketJunkSize = builder.cookieReplyPacketJunkSize;
        transportPacketJunkSize = builder.transportPacketJunkSize;
        initPacketMagicHeader = builder.initPacketMagicHeader;
        responsePacketMagicHeader = builder.responsePacketMagicHeader;
        underloadPacketMagicHeader = builder.underloadPacketMagicHeader;
        transportPacketMagicHeader = builder.transportPacketMagicHeader;
        // The Fake-SNI setting is stored as the tag it lowers to, so an
        // imported `I1 = <quic sni=...>` and a name typed into the editor
        // produce one identical config.
        specialJunkI1 = builder.fakeSni.isPresent()
                ? Optional.of("<quic sni=" + builder.fakeSni.get() + ">")
                : builder.specialJunkI1;
        specialJunkI2 = builder.specialJunkI2;
        specialJunkI3 = builder.specialJunkI3;
        specialJunkI4 = builder.specialJunkI4;
        specialJunkI5 = builder.specialJunkI5;
        fakeSni = builder.fakeSni;
        headerProtectionKey = builder.headerProtectionKey;
        contentPaddingAddition = builder.contentPaddingAddition;
        rekeyAfterTime = builder.rekeyAfterTime;
        rekeyTimeout = builder.rekeyTimeout;
        rejectAfterTime = builder.rejectAfterTime;
        keepaliveTimeout = builder.keepaliveTimeout;
        maxHandshakeAttempts = builder.maxHandshakeAttempts;
        randomTrailers = builder.randomTrailers;
        disableCookies = builder.disableCookies;
        tcpOverUdp = builder.tcpOverUdp;
        udpOverTcp = builder.udpOverTcp;
    }

    /**
     * Parses an series of "KEY = VALUE" lines into an {@code Interface}. Throws
     * {@link ParseException} if the input is not well-formed or contains unknown attributes.
     *
     * @param lines An iterable sequence of lines, containing at least a private key attribute
     * @return An {@code Interface} with all of the attributes from {@code lines} set
     */
    public static Interface parse(final Iterable<? extends CharSequence> lines)
            throws BadConfigException {
        final Builder builder = new Builder();
        for (final CharSequence line : lines) {
            final Attribute attribute = Attribute.parse(line).orElseThrow(() ->
                    new BadConfigException(Section.INTERFACE, Location.TOP_LEVEL,
                            Reason.SYNTAX_ERROR, line));
            switch (attribute.getKey().toLowerCase(Locale.ENGLISH)) {
                case "address":
                    builder.parseAddresses(attribute.getValue());
                    break;
                case "dns":
                    builder.parseDnsServers(attribute.getValue());
                    break;
                case "excludedapplications":
                    builder.parseExcludedApplications(attribute.getValue());
                    break;
                case "includedapplications":
                    builder.parseIncludedApplications(attribute.getValue());
                    break;
                case "listenport":
                    builder.parseListenPort(attribute.getValue());
                    break;
                case "mtu":
                    builder.parseMtu(attribute.getValue());
                    break;
                case "privatekey":
                    builder.parsePrivateKey(attribute.getValue());
                    break;
                case "jc":
                    builder.parseJunkPacketCount(attribute.getValue());
                    break;
                case "jmin":
                    builder.parseJunkPacketMinSize(attribute.getValue());
                    break;
                case "jmax":
                    builder.parseJunkPacketMaxSize(attribute.getValue());
                    break;
                case "s1":
                    builder.parseInitPacketJunkSize(attribute.getValue());
                    break;
                case "s2":
                    builder.parseResponsePacketJunkSize(attribute.getValue());
                    break;
                case "s3":
                    builder.parseCookieReplyPacketJunkSize(attribute.getValue());
                    break;
                case "s4":
                    builder.parseTransportPacketJunkSize(attribute.getValue());
                    break;
                case "h1":
                    builder.parseInitPacketMagicHeader(attribute.getValue());
                    break;
                case "h2":
                    builder.parseResponsePacketMagicHeader(attribute.getValue());
                    break;
                case "h3":
                    builder.parseUnderloadPacketMagicHeader(attribute.getValue());
                    break;
                case "h4":
                    builder.parseTransportPacketMagicHeader(attribute.getValue());
                    break;
                case "i1":
                    builder.parseSpecialJunkI1(attribute.getValue());
                    break;
                case "i2":
                    builder.parseSpecialJunkI2(attribute.getValue());
                    break;
                case "i3":
                    builder.parseSpecialJunkI3(attribute.getValue());
                    break;
                case "i4":
                    builder.parseSpecialJunkI4(attribute.getValue());
                    break;
                case "i5":
                    builder.parseSpecialJunkI5(attribute.getValue());
                    break;
                case "fakesni":
                    builder.parseFakeSni(attribute.getValue());
                    break;
                case "headerprotectionkey":
                    builder.parseHeaderProtectionKey(attribute.getValue());
                    break;
                case "contentpaddingaddition":
                    builder.parseContentPaddingAddition(attribute.getValue());
                    break;
                case "rekeyaftertime":
                    builder.parseRekeyAfterTime(attribute.getValue());
                    break;
                case "rekeytimeout":
                    builder.parseRekeyTimeout(attribute.getValue());
                    break;
                case "rejectaftertime":
                    builder.parseRejectAfterTime(attribute.getValue());
                    break;
                case "keepalivetimeout":
                    builder.parseKeepaliveTimeout(attribute.getValue());
                    break;
                case "maxhandshakeattempts":
                    builder.parseMaxHandshakeAttempts(attribute.getValue());
                    break;
                case "randomtrailers":
                    builder.parseRandomTrailers(attribute.getValue());
                    break;
                case "disablecookies":
                    builder.parseDisableCookies(attribute.getValue());
                    break;
                case "tcpoverudp":
                    builder.parseTcpOverUdp(attribute.getValue());
                    break;
                case "udpovertcp":
                    builder.parseUdpOverTcp(attribute.getValue());
                    break;
                default:
                    throw new BadConfigException(Section.INTERFACE, Location.TOP_LEVEL,
                            Reason.UNKNOWN_ATTRIBUTE, attribute.getKey());
            }
        }
        return builder.build();
    }

    @Override
    public boolean equals(final Object obj) {
        if (!(obj instanceof Interface))
            return false;
        final Interface other = (Interface) obj;
        return addresses.equals(other.addresses)
                && dnsServers.equals(other.dnsServers)
                && dnsSearchDomains.equals(other.dnsSearchDomains)
                && excludedApplications.equals(other.excludedApplications)
                && includedApplications.equals(other.includedApplications)
                && keyPair.equals(other.keyPair)
                && listenPort.equals(other.listenPort)
                && mtu.equals(other.mtu)
                && junkPacketCount.equals(other.junkPacketCount)
                && junkPacketMinSize.equals(other.junkPacketMinSize)
                && junkPacketMaxSize.equals(other.junkPacketMaxSize)
                && initPacketJunkSize.equals(other.initPacketJunkSize)
                && responsePacketJunkSize.equals(other.responsePacketJunkSize)
                && cookieReplyPacketJunkSize.equals(other.cookieReplyPacketJunkSize)
                && transportPacketJunkSize.equals(other.transportPacketJunkSize)
                && initPacketMagicHeader.equals(other.initPacketMagicHeader)
                && responsePacketMagicHeader.equals(other.responsePacketMagicHeader)
                && underloadPacketMagicHeader.equals(other.underloadPacketMagicHeader)
                && transportPacketMagicHeader.equals(other.transportPacketMagicHeader)
                && specialJunkI1.equals(other.specialJunkI1)
                && specialJunkI2.equals(other.specialJunkI2)
                && specialJunkI3.equals(other.specialJunkI3)
                && specialJunkI4.equals(other.specialJunkI4)
                && specialJunkI5.equals(other.specialJunkI5)
                && fakeSni.equals(other.fakeSni)
                && headerProtectionKey.equals(other.headerProtectionKey)
                && contentPaddingAddition.equals(other.contentPaddingAddition)
                && rekeyAfterTime.equals(other.rekeyAfterTime)
                && rekeyTimeout.equals(other.rekeyTimeout)
                && rejectAfterTime.equals(other.rejectAfterTime)
                && keepaliveTimeout.equals(other.keepaliveTimeout)
                && maxHandshakeAttempts.equals(other.maxHandshakeAttempts)
                && randomTrailers.equals(other.randomTrailers)
                && disableCookies.equals(other.disableCookies)
                && tcpOverUdp.equals(other.tcpOverUdp)
                && udpOverTcp.equals(other.udpOverTcp);
    }

    /**
     * Returns the set of IP addresses assigned to the interface.
     *
     * @return a set of {@link InetNetwork}s
     */
    public Set<InetNetwork> getAddresses() {
        // The collection is already immutable.
        return addresses;
    }

    /**
     * Returns the set of DNS servers associated with the interface.
     *
     * @return a set of {@link InetAddress}es
     */
    public Set<InetAddress> getDnsServers() {
        // The collection is already immutable.
        return dnsServers;
    }

    /**
     * Returns the set of DNS search domains associated with the interface.
     *
     * @return a set of strings
     */
    public Set<String> getDnsSearchDomains() {
        // The collection is already immutable.
        return dnsSearchDomains;
    }

    /**
     * Returns the set of applications excluded from using the interface.
     *
     * @return a set of package names
     */
    public Set<String> getExcludedApplications() {
        // The collection is already immutable.
        return excludedApplications;
    }

    /**
     * Returns the set of applications included exclusively for using the interface.
     *
     * @return a set of package names
     */
    public Set<String> getIncludedApplications() {
        // The collection is already immutable.
        return includedApplications;
    }

    /**
     * Returns the public/private key pair used by the interface.
     *
     * @return a key pair
     */
    public KeyPair getKeyPair() {
        return keyPair;
    }

    /**
     * Returns the UDP port number that the AmneziaWG interface will listen on.
     *
     * @return a UDP port number, or {@code Optional.empty()} if none is configured
     */
    public Optional<Integer> getListenPort() {
        return listenPort;
    }

    /**
     * Returns the MTU used for the AmneziaWG interface.
     *
     * @return the MTU, or {@code Optional.empty()} if none is configured
     */
    public Optional<Integer> getMtu() {
        return mtu;
    }

    /**
     * Returns the junkPacketCount used for the AmneziaWG interface.
     *
     * @return the junkPacketCount, or {@code Optional.empty()} if none is configured
     */
    public Optional<Integer> getJunkPacketCount() {
        return junkPacketCount;
    }

    /**
     * Returns the junkPacketMinSize used for the AmneziaWG interface.
     *
     * @return the junkPacketMinSize, or {@code Optional.empty()} if none is configured
     */
    public Optional<Integer> getJunkPacketMinSize() {
        return junkPacketMinSize;
    }

    /**
     * Returns the junkPacketMaxSize used for the AmneziaWG interface.
     *
     * @return the junkPacketMaxSize, or {@code Optional.empty()} if none is configured
     */
    public Optional<Integer> getJunkPacketMaxSize() {
        return junkPacketMaxSize;
    }

    /**
     * Returns the initPacketJunkSize used for the AmneziaWG interface.
     *
     * @return the initPacketJunkSize, or {@code Optional.empty()} if none is configured
     */
    public Optional<Integer> getInitPacketJunkSize() {
        return initPacketJunkSize;
    }

    /**
     * Returns the responsePacketJunkSize used for the AmneziaWG interface.
     *
     * @return the responsePacketJunkSize, or {@code Optional.empty()} if none is configured
     */
    public Optional<Integer> getResponsePacketJunkSize() {
        return responsePacketJunkSize;
    }

    /**
     * Returns the cookieReplyPacketJunkSize used for the AmneziaWG interface.
     *
     * @return the cookieReplyPacketJunkSize, or {@code Optional.empty()} if none is configured
     */
    public Optional<Integer> getCookieReplyPacketJunkSize() {
        return cookieReplyPacketJunkSize;
    }

    /**
     * Returns the transportPacketJunkSize used for the AmneziaWG interface.
     *
     * @return the transportPacketJunkSize, or {@code Optional.empty()} if none is configured
     */
    public Optional<Integer> getTransportPacketJunkSize() {
        return transportPacketJunkSize;
    }

    /**
     * Returns the initPacketMagicHeader used for the AmneziaWG interface.
     *
     * @return the initPacketMagicHeader, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getInitPacketMagicHeader() {
        return initPacketMagicHeader;
    }

    /**
     * Returns the responsePacketMagicHeader used for the AmneziaWG interface.
     *
     * @return the responsePacketMagicHeader, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getResponsePacketMagicHeader() {
        return responsePacketMagicHeader;
    }

    /**
     * Returns the underloadPacketMagicHeader used for the AmneziaWG interface.
     *
     * @return the underloadPacketMagicHeader, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getUnderloadPacketMagicHeader() {
        return underloadPacketMagicHeader;
    }

    /**
     * Returns the transportPacketMagicHeader used for the AmneziaWG interface.
     *
     * @return the transportPacketMagicHeader, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getTransportPacketMagicHeader() {
        return transportPacketMagicHeader;
    }

    /**
     * Returns the specialJunkI1 used for the AmneziaWG interface.
     *
     * @return the specialJunkI1, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getSpecialJunkI1() {
        return specialJunkI1;
    }

    /**
     * Returns the host name to impersonate, when one was set.
     *
     * This is the raw setting, not the generated packet: the engine builds a
     * fresh QUIC Initial for it on every handshake. It is already folded into
     * the I1 value this object serializes.
     *
     * @return the host name, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getFakeSni() {
        return fakeSni;
    }

    /**
     * Returns the specialJunkI2 used for the AmneziaWG interface.
     *
     * @return the specialJunkI2, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getSpecialJunkI2() {
        return specialJunkI2;
    }

    /**
     * Returns the specialJunkI3 used for the AmneziaWG interface.
     *
     * @return the specialJunkI3, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getSpecialJunkI3() {
        return specialJunkI3;
    }

    /**
     * Returns the specialJunkI4 used for the AmneziaWG interface.
     *
     * @return the specialJunkI4, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getSpecialJunkI4() {
        return specialJunkI4;
    }

    /**
     * Returns the specialJunkI5 used for the AmneziaWG interface.
     *
     * @return the specialJunkI5, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getSpecialJunkI5() {
        return specialJunkI5;
    }

    /**
     * Returns the headerProtectionKey used for the AmneziaWG interface.
     *
     * @return the headerProtectionKey, or {@code Optional.empty()} if none is configured
     */
    public Optional<Key> getHeaderProtectionKey() {
        return headerProtectionKey;
    }

    /**
     * Returns the contentPaddingAddition used for the AmneziaWG interface.
     *
     * @return the contentPaddingAddition, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getContentPaddingAddition() {
        return contentPaddingAddition;
    }

    /**
     * Returns the rekeyAfterTime used for the AmneziaWG interface.
     *
     * @return the rekeyAfterTime, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getRekeyAfterTime() {
        return rekeyAfterTime;
    }

    /**
     * Returns the rekeyTimeout used for the AmneziaWG interface.
     *
     * @return the rekeyTimeout, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getRekeyTimeout() {
        return rekeyTimeout;
    }

    /**
     * Returns the rejectAfterTime used for the AmneziaWG interface.
     *
     * @return the rejectAfterTime, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getRejectAfterTime() {
        return rejectAfterTime;
    }

    /**
     * Returns the keepaliveTimeout used for the AmneziaWG interface.
     *
     * @return the keepaliveTimeout, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getKeepaliveTimeout() {
        return keepaliveTimeout;
    }

    /**
     * Returns the maxHandshakeAttempts used for the AmneziaWG interface.
     *
     * @return the maxHandshakeAttempts, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getMaxHandshakeAttempts() {
        return maxHandshakeAttempts;
    }

    /**
     * Returns whether random trailers are enabled for the AmneziaWG interface.
     *
     * @return the randomTrailers value, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getRandomTrailers() {
        return randomTrailers;
    }

    /**
     * Returns whether cookies are disabled for the AmneziaWG interface.
     *
     * @return the disableCookies value, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getDisableCookies() {
        return disableCookies;
    }

    /**
     * "Режим TCP-over-UDP": applications' TCP segments are carried inside the
     * tunnel's UDP datagrams. This is the normal, safe direction and needs no
     * change to the wire format.
     *
     * @return the tcpOverUdp value, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getTcpOverUdp() {
        return tcpOverUdp;
    }

    /**
     * "Режим UDP-over-TCP": the tunnel's datagrams are framed inside a real TCP
     * connection, with Nagle disabled. Use with caution - see the UI warning.
     *
     * @return the udpOverTcp value, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getUdpOverTcp() {
        return udpOverTcp;
    }

    @Override
    public int hashCode() {
        int hash = 1;
        hash = 31 * hash + addresses.hashCode();
        hash = 31 * hash + dnsServers.hashCode();
        hash = 31 * hash + excludedApplications.hashCode();
        hash = 31 * hash + includedApplications.hashCode();
        hash = 31 * hash + keyPair.hashCode();
        hash = 31 * hash + listenPort.hashCode();
        hash = 31 * hash + mtu.hashCode();
        hash = 31 * hash + junkPacketCount.hashCode();
        hash = 31 * hash + junkPacketMinSize.hashCode();
        hash = 31 * hash + junkPacketMaxSize.hashCode();
        hash = 31 * hash + initPacketJunkSize.hashCode();
        hash = 31 * hash + responsePacketJunkSize.hashCode();
        hash = 31 * hash + cookieReplyPacketJunkSize.hashCode();
        hash = 31 * hash + transportPacketJunkSize.hashCode();
        hash = 31 * hash + initPacketMagicHeader.hashCode();
        hash = 31 * hash + responsePacketMagicHeader.hashCode();
        hash = 31 * hash + underloadPacketMagicHeader.hashCode();
        hash = 31 * hash + transportPacketMagicHeader.hashCode();
        hash = 31 * hash + specialJunkI1.hashCode();
        hash = 31 * hash + specialJunkI2.hashCode();
        hash = 31 * hash + specialJunkI3.hashCode();
        hash = 31 * hash + specialJunkI4.hashCode();
        hash = 31 * hash + specialJunkI5.hashCode();
        hash = 31 * hash + fakeSni.hashCode();
        hash = 31 * hash + headerProtectionKey.hashCode();
        hash = 31 * hash + contentPaddingAddition.hashCode();
        hash = 31 * hash + rekeyAfterTime.hashCode();
        hash = 31 * hash + rekeyTimeout.hashCode();
        hash = 31 * hash + rejectAfterTime.hashCode();
        hash = 31 * hash + keepaliveTimeout.hashCode();
        hash = 31 * hash + maxHandshakeAttempts.hashCode();
        hash = 31 * hash + randomTrailers.hashCode();
        hash = 31 * hash + disableCookies.hashCode();
        hash = 31 * hash + tcpOverUdp.hashCode();
        hash = 31 * hash + udpOverTcp.hashCode();
        return hash;
    }

    /**
     * Converts the {@code Interface} into a string suitable for debugging purposes. The {@code
     * Interface} is identified by its public key and (if set) the port used for its UDP socket.
     *
     * @return A concise single-line identifier for the {@code Interface}
     */
    @Override
    public String toString() {
        final StringBuilder sb = new StringBuilder("(Interface ");
        sb.append(keyPair.getPublicKey().toBase64());
        listenPort.ifPresent(lp -> sb.append(" @").append(lp));
        sb.append(')');
        return sb.toString();
    }

    /**
     * Converts the {@code Interface} into a string suitable for inclusion in a {@code awg-quick}
     * configuration file.
     *
     * @return The {@code Interface} represented as a series of "Key = Value" lines
     */
    public String toAwgQuickString() {
        final StringBuilder sb = new StringBuilder();
        if (!addresses.isEmpty())
            sb.append("Address = ").append(Attribute.join(addresses)).append('\n');
        if (!dnsServers.isEmpty()) {
            final List<String> dnsServerStrings = dnsServers.stream().map(InetAddress::getHostAddress).collect(Collectors.toList());
            dnsServerStrings.addAll(dnsSearchDomains);
            sb.append("DNS = ").append(Attribute.join(dnsServerStrings)).append('\n');
        }
        if (!excludedApplications.isEmpty())
            sb.append("ExcludedApplications = ").append(Attribute.join(excludedApplications)).append('\n');
        if (!includedApplications.isEmpty())
            sb.append("IncludedApplications = ").append(Attribute.join(includedApplications)).append('\n');
        listenPort.ifPresent(lp -> sb.append("ListenPort = ").append(lp).append('\n'));
        mtu.ifPresent(m -> sb.append("MTU = ").append(m).append('\n'));
        junkPacketCount.ifPresent(jc -> sb.append("Jc = ").append(jc).append('\n'));
        junkPacketMinSize.ifPresent(jmin -> sb.append("Jmin = ").append(jmin).append('\n'));
        junkPacketMaxSize.ifPresent(jmax -> sb.append("Jmax = ").append(jmax).append('\n'));
        initPacketJunkSize.ifPresent(s1 -> sb.append("S1 = ").append(s1).append('\n'));
        responsePacketJunkSize.ifPresent(s2 -> sb.append("S2 = ").append(s2).append('\n'));
        cookieReplyPacketJunkSize.ifPresent(s3 -> sb.append("S3 = ").append(s3).append('\n'));
        transportPacketJunkSize.ifPresent(s4 -> sb.append("S4 = ").append(s4).append('\n'));
        initPacketMagicHeader.ifPresent(h1 -> sb.append("H1 = ").append(h1).append('\n'));
        responsePacketMagicHeader.ifPresent(h2 -> sb.append("H2 = ").append(h2).append('\n'));
        underloadPacketMagicHeader.ifPresent(h3 -> sb.append("H3 = ").append(h3).append('\n'));
        transportPacketMagicHeader.ifPresent(h4 -> sb.append("H4 = ").append(h4).append('\n'));
        specialJunkI1.ifPresent(i1 -> sb.append("I1 = ").append(i1).append('\n'));
        specialJunkI2.ifPresent(i2 -> sb.append("I2 = ").append(i2).append('\n'));
        specialJunkI3.ifPresent(i3 -> sb.append("I3 = ").append(i3).append('\n'));
        specialJunkI4.ifPresent(i4 -> sb.append("I4 = ").append(i4).append('\n'));
        specialJunkI5.ifPresent(i5 -> sb.append("I5 = ").append(i5).append('\n'));
        headerProtectionKey.ifPresent(hpk -> sb.append("HeaderProtectionKey = ").append(hpk.toBase64()).append('\n'));
        contentPaddingAddition.ifPresent(cpa -> sb.append("ContentPaddingAddition = ").append(cpa).append('\n'));
        rekeyAfterTime.ifPresent(rat -> sb.append("RekeyAfterTime = ").append(rat).append('\n'));
        rekeyTimeout.ifPresent(rt -> sb.append("RekeyTimeout = ").append(rt).append('\n'));
        rejectAfterTime.ifPresent(rjat -> sb.append("RejectAfterTime = ").append(rjat).append('\n'));
        keepaliveTimeout.ifPresent(kt -> sb.append("KeepaliveTimeout = ").append(kt).append('\n'));
        maxHandshakeAttempts.ifPresent(mha -> sb.append("MaxHandshakeAttempts = ").append(mha).append('\n'));
        randomTrailers.ifPresent(rt -> sb.append("RandomTrailers = ").append(rt).append('\n'));
        disableCookies.ifPresent(dc -> sb.append("DisableCookies = ").append(dc).append('\n'));
        tcpOverUdp.ifPresent(v -> sb.append("TcpOverUdp = ").append(v).append('\n'));
        udpOverTcp.ifPresent(v -> sb.append("UdpOverTcp = ").append(v).append('\n'));
        sb.append("PrivateKey = ").append(keyPair.getPrivateKey().toBase64()).append('\n');
        return sb.toString();
    }

    /**
     * Serializes the {@code Interface} for use with the AmneziaWG cross-platform userspace API.
     * Note that not all attributes are included in this representation.
     *
     * @return the {@code Interface} represented as a series of "KEY=VALUE" lines
     */
    public String toAwgUserspaceString() {
        final StringBuilder sb = new StringBuilder();
        sb.append("private_key=").append(keyPair.getPrivateKey().toHex()).append('\n');
        listenPort.ifPresent(lp -> sb.append("listen_port=").append(lp).append('\n'));
        junkPacketCount.ifPresent(jc -> sb.append("jc=").append(jc).append('\n'));
        junkPacketMinSize.ifPresent(jmin -> sb.append("jmin=").append(jmin).append('\n'));
        junkPacketMaxSize.ifPresent(jmax -> sb.append("jmax=").append(jmax).append('\n'));
        initPacketJunkSize.ifPresent(s1 -> sb.append("s1=").append(s1).append('\n'));
        responsePacketJunkSize.ifPresent(s2 -> sb.append("s2=").append(s2).append('\n'));
        cookieReplyPacketJunkSize.ifPresent(s3 -> sb.append("s3=").append(s3).append('\n'));
        transportPacketJunkSize.ifPresent(s4 -> sb.append("s4=").append(s4).append('\n'));
        initPacketMagicHeader.ifPresent(h1 -> sb.append("h1=").append(h1).append('\n'));
        responsePacketMagicHeader.ifPresent(h2 -> sb.append("h2=").append(h2).append('\n'));
        underloadPacketMagicHeader.ifPresent(h3 -> sb.append("h3=").append(h3).append('\n'));
        transportPacketMagicHeader.ifPresent(h4 -> sb.append("h4=").append(h4).append('\n'));
        specialJunkI1.ifPresent(i1 -> sb.append("i1=").append(i1).append('\n'));
        specialJunkI2.ifPresent(i2 -> sb.append("i2=").append(i2).append('\n'));
        specialJunkI3.ifPresent(i3 -> sb.append("i3=").append(i3).append('\n'));
        specialJunkI4.ifPresent(i4 -> sb.append("i4=").append(i4).append('\n'));
        specialJunkI5.ifPresent(i5 -> sb.append("i5=").append(i5).append('\n'));
        headerProtectionKey.ifPresent(hpk -> sb.append("header_protection_key=").append(hpk.toHex()).append('\n'));
        contentPaddingAddition.ifPresent(cpa -> sb.append("content_padding_addition=").append(cpa).append('\n'));
        rekeyAfterTime.ifPresent(rat -> sb.append("rekey_after_time=").append(rat).append('\n'));
        rekeyTimeout.ifPresent(rt -> sb.append("rekey_timeout=").append(rt).append('\n'));
        rejectAfterTime.ifPresent(rjat -> sb.append("reject_after_time=").append(rjat).append('\n'));
        keepaliveTimeout.ifPresent(kt -> sb.append("keepalive_timeout=").append(kt).append('\n'));
        maxHandshakeAttempts.ifPresent(mha -> sb.append("max_handshake_attempts=").append(mha).append('\n'));
        randomTrailers.ifPresent(rt -> sb.append("random_trailers=").append(toUapiBool(rt)).append('\n'));
        disableCookies.ifPresent(dc -> sb.append("disable_cookies=").append(toUapiBool(dc)).append('\n'));
        tcpOverUdp.ifPresent(v -> sb.append("tcp_over_udp=").append(toUapiBool(v)).append('\n'));
        udpOverTcp.ifPresent(v -> sb.append("udp_over_tcp=").append(toUapiBool(v)).append('\n'));
        return sb.toString();
    }

    /**
     * Converts awg-quick on/off (and 0/1/true/false) to UAPI 1/0.
     * amneziawg-go uses {@code strconv.ParseBool} and rejects "on"/"off".
     */
    private static String toUapiBool(final String value) {
        if (value == null) {
            return "0";
        }
        switch (value.trim().toLowerCase()) {
            case "on":
            case "1":
            case "true":
            case "t":
            case "yes":
                return "1";
            default:
                return "0";
        }
    }

    @SuppressWarnings("UnusedReturnValue")
    public static final class Builder {
        // Defaults to an empty set.
        private final Set<InetNetwork> addresses = new LinkedHashSet<>();
        // Defaults to an empty set.
        private final Set<InetAddress> dnsServers = new LinkedHashSet<>();
        // Defaults to an empty set.
        private final Set<String> dnsSearchDomains = new LinkedHashSet<>();
        // Defaults to an empty set.
        private final Set<String> excludedApplications = new LinkedHashSet<>();
        // Defaults to an empty set.
        private final Set<String> includedApplications = new LinkedHashSet<>();
        // No default; must be provided before building.
        @Nullable private KeyPair keyPair;
        // Defaults to not present.
        private Optional<Integer> listenPort = Optional.empty();
        // Defaults to not present.
        private Optional<Integer> mtu = Optional.empty();
        // Defaults to not present.
        private Optional<Integer> junkPacketCount = Optional.empty();
        // Defaults to not present.
        private Optional<Integer> junkPacketMinSize = Optional.empty();
        // Defaults to not present.
        private Optional<Integer> junkPacketMaxSize = Optional.empty();
        // Defaults to not present.
        private Optional<Integer> initPacketJunkSize = Optional.empty();
        // Defaults to not present.
        private Optional<Integer> responsePacketJunkSize = Optional.empty();
        // Defaults to not present.
        private Optional<Integer> cookieReplyPacketJunkSize = Optional.empty();
        // Defaults to not present.
        private Optional<Integer> transportPacketJunkSize = Optional.empty();
        // Defaults to not present.
        private Optional<String> initPacketMagicHeader = Optional.empty();
        // Defaults to not present.
        private Optional<String> responsePacketMagicHeader = Optional.empty();
        // Defaults to not present.
        private Optional<String> underloadPacketMagicHeader = Optional.empty();
        // Defaults to not present.
        private Optional<String> transportPacketMagicHeader = Optional.empty();
        // Defaults to not present.
        private Optional<String> specialJunkI1 = Optional.empty();
        // Defaults to not present.
        private Optional<String> specialJunkI2 = Optional.empty();
        // Defaults to not present.
        private Optional<String> specialJunkI3 = Optional.empty();
        // Defaults to not present.
        private Optional<String> specialJunkI4 = Optional.empty();
        // Defaults to not present.
        private Optional<String> specialJunkI5 = Optional.empty();
        private Optional<String> fakeSni = Optional.empty();
        // Defaults to not present.
        private Optional<Key> headerProtectionKey = Optional.empty();
        // Defaults to not present.
        private Optional<String> contentPaddingAddition = Optional.empty();
        // Defaults to not present.
        private Optional<String> rekeyAfterTime = Optional.empty();
        // Defaults to not present.
        private Optional<String> rekeyTimeout = Optional.empty();
        // Defaults to not present.
        private Optional<String> rejectAfterTime = Optional.empty();
        // Defaults to not present.
        private Optional<String> keepaliveTimeout = Optional.empty();
        // Defaults to not present.
        private Optional<String> maxHandshakeAttempts = Optional.empty();
        // Defaults to not present.
        private Optional<String> randomTrailers = Optional.empty();
        // Defaults to not present.
        private Optional<String> disableCookies = Optional.empty();
        private Optional<String> tcpOverUdp = Optional.empty();
        private Optional<String> udpOverTcp = Optional.empty();

        public Builder addAddress(final InetNetwork address) {
            addresses.add(address);
            return this;
        }

        public Builder addAddresses(final Collection<InetNetwork> addresses) {
            this.addresses.addAll(addresses);
            return this;
        }

        public Builder addDnsServer(final InetAddress dnsServer) {
            dnsServers.add(dnsServer);
            return this;
        }

        public Builder addDnsServers(final Collection<? extends InetAddress> dnsServers) {
            this.dnsServers.addAll(dnsServers);
            return this;
        }

        public Builder addDnsSearchDomain(final String dnsSearchDomain) {
            dnsSearchDomains.add(dnsSearchDomain);
            return this;
        }

        public Builder addDnsSearchDomains(final Collection<String> dnsSearchDomains) {
            this.dnsSearchDomains.addAll(dnsSearchDomains);
            return this;
        }

        public Interface build() throws BadConfigException {
            if (keyPair == null)
                throw new BadConfigException(Section.INTERFACE, Location.PRIVATE_KEY,
                        Reason.MISSING_ATTRIBUTE, null);
            if (!includedApplications.isEmpty() && !excludedApplications.isEmpty())
                throw new BadConfigException(Section.INTERFACE, Location.INCLUDED_APPLICATIONS,
                        Reason.INVALID_KEY, null);
            return new Interface(this);
        }

        public Builder excludeApplication(final String application) {
            excludedApplications.add(application);
            return this;
        }

        public Builder excludeApplications(final Collection<String> applications) {
            excludedApplications.addAll(applications);
            return this;
        }

        public Builder includeApplication(final String application) {
            includedApplications.add(application);
            return this;
        }

        public Builder includeApplications(final Collection<String> applications) {
            includedApplications.addAll(applications);
            return this;
        }

        public Builder parseAddresses(final CharSequence addresses) throws BadConfigException {
            try {
                for (final String address : Attribute.split(addresses))
                    addAddress(InetNetwork.parse(address));
                return this;
            } catch (final ParseException e) {
                throw new BadConfigException(Section.INTERFACE, Location.ADDRESS, e);
            }
        }

        public Builder parseDnsServers(final CharSequence dnsServers) throws BadConfigException {
            try {
                for (final String dnsServer : Attribute.split(dnsServers)) {
                    try {
                        addDnsServer(InetAddresses.parse(dnsServer));
                    } catch (final ParseException e) {
                        if (e.getParsingClass() != InetAddress.class || !InetAddresses.isHostname(dnsServer))
                            throw e;
                        addDnsSearchDomain(dnsServer);
                    }
                }
                return this;
            } catch (final ParseException e) {
                throw new BadConfigException(Section.INTERFACE, Location.DNS, e);
            }
        }

        public Builder parseExcludedApplications(final CharSequence apps) {
            return excludeApplications(List.of(Attribute.split(apps)));
        }

        public Builder parseIncludedApplications(final CharSequence apps) {
            return includeApplications(List.of(Attribute.split(apps)));
        }

        public Builder parseListenPort(final String listenPort) throws BadConfigException {
            try {
                return setListenPort(Integer.parseInt(listenPort));
            } catch (final NumberFormatException e) {
                throw new BadConfigException(Section.INTERFACE, Location.LISTEN_PORT, listenPort, e);
            }
        }

        public Builder parseMtu(final String mtu) throws BadConfigException {
            try {
                return setMtu(Integer.parseInt(mtu));
            } catch (final NumberFormatException e) {
                throw new BadConfigException(Section.INTERFACE, Location.MTU, mtu, e);
            }
        }

        public Builder parseJunkPacketCount(final String junkPacketCount) throws BadConfigException {
            try {
                return setJunkPacketCount(Integer.parseInt(junkPacketCount));
            } catch (final NumberFormatException e) {
                throw new BadConfigException(Section.INTERFACE, Location.JUNK_PACKET_COUNT, junkPacketCount, e);
            }
        }

        public Builder parseJunkPacketMinSize(final String junkPacketMinSize) throws BadConfigException {
            try {
                return setJunkPacketMinSize(Integer.parseInt(junkPacketMinSize));
            } catch (final NumberFormatException e) {
                throw new BadConfigException(Section.INTERFACE, Location.JUNK_PACKET_MIN_SIZE, junkPacketMinSize, e);
            }
        }

        public Builder parseJunkPacketMaxSize(final String junkPacketMaxSize) throws BadConfigException {
            try {
                return setJunkPacketMaxSize(Integer.parseInt(junkPacketMaxSize));
            } catch (final NumberFormatException e) {
                throw new BadConfigException(Section.INTERFACE, Location.JUNK_PACKET_MAX_SIZE, junkPacketMaxSize, e);
            }
        }

        public Builder parseInitPacketJunkSize(final String initPacketJunkSize) throws BadConfigException {
            try {
                return setInitPacketJunkSize(Integer.parseInt(initPacketJunkSize));
            } catch (final NumberFormatException e) {
                throw new BadConfigException(Section.INTERFACE, Location.INIT_PACKET_JUNK_SIZE, initPacketJunkSize, e);
            }
        }

        public Builder parseResponsePacketJunkSize(final String responsePacketJunkSize) throws BadConfigException {
            try {
                return setResponsePacketJunkSize(Integer.parseInt(responsePacketJunkSize));
            } catch (final NumberFormatException e) {
                throw new BadConfigException(Section.INTERFACE, Location.RESPONSE_PACKET_JUNK_SIZE, responsePacketJunkSize, e);
            }
        }

        public Builder parseCookieReplyPacketJunkSize(final String cookieReplyPacketJunkSize) throws BadConfigException {
            try {
                return setCookieReplyPacketJunkSize(Integer.parseInt(cookieReplyPacketJunkSize));
            } catch (final NumberFormatException e) {
                throw new BadConfigException(Section.INTERFACE, Location.COOKIE_REPLY_PACKET_JUNK_SIZE, cookieReplyPacketJunkSize, e);
            }
        }

        public Builder parseTransportPacketJunkSize(final String transportPacketJunkSize) throws BadConfigException {
            try {
                return setTransportPacketJunkSize(Integer.parseInt(transportPacketJunkSize));
            } catch (final NumberFormatException e) {
                throw new BadConfigException(Section.INTERFACE, Location.TRANSPORT_PACKET_JUNK_SIZE, transportPacketJunkSize, e);
            }
        }

        public Builder parseInitPacketMagicHeader(final String initPacketMagicHeader) throws BadConfigException {
            if (initPacketMagicHeader == null || initPacketMagicHeader.trim().isEmpty()) {
                this.initPacketMagicHeader = Optional.empty();
            } else {
                this.initPacketMagicHeader = Optional.of(initPacketMagicHeader.trim());
            }
            return this;
        }

        public Builder parseResponsePacketMagicHeader(final String responsePacketMagicHeader) throws BadConfigException {
            if (responsePacketMagicHeader == null || responsePacketMagicHeader.trim().isEmpty()) {
                this.responsePacketMagicHeader = Optional.empty();
            } else {
                this.responsePacketMagicHeader = Optional.of(responsePacketMagicHeader.trim());
            }
            return this;
        }

        public Builder parseUnderloadPacketMagicHeader(final String underloadPacketMagicHeader) throws BadConfigException {
            if (underloadPacketMagicHeader == null || underloadPacketMagicHeader.trim().isEmpty()) {
                this.underloadPacketMagicHeader = Optional.empty();
            } else {
                this.underloadPacketMagicHeader = Optional.of(underloadPacketMagicHeader.trim());
            }
            return this;
        }
        
        public Builder parseTransportPacketMagicHeader(final String transportPacketMagicHeader) throws BadConfigException {
            if (transportPacketMagicHeader == null || transportPacketMagicHeader.trim().isEmpty()) {
                this.transportPacketMagicHeader = Optional.empty();
            } else {
                this.transportPacketMagicHeader = Optional.of(transportPacketMagicHeader.trim());
            }
            return this;
        }

        public Builder parseSpecialJunkI1(final String specialJunkI1) throws BadConfigException {
            if (specialJunkI1 == null || specialJunkI1.trim().isEmpty()) {
                this.specialJunkI1 = Optional.empty();
            } else {
                this.specialJunkI1 = Optional.of(specialJunkI1.trim());
            }
            return this;
        }

        public Builder parseSpecialJunkI2(final String specialJunkI2) throws BadConfigException {
            if (specialJunkI2 == null || specialJunkI2.trim().isEmpty()) {
                this.specialJunkI2 = Optional.empty();
            } else {
                this.specialJunkI2 = Optional.of(specialJunkI2.trim());
            }
            return this;
        }

        public Builder parseSpecialJunkI3(final String specialJunkI3) throws BadConfigException {
            if (specialJunkI3 == null || specialJunkI3.trim().isEmpty()) {
                this.specialJunkI3 = Optional.empty();
            } else {
                this.specialJunkI3 = Optional.of(specialJunkI3.trim());
            }
            return this;
        }

        public Builder parseSpecialJunkI4(final String specialJunkI4) throws BadConfigException {
            if (specialJunkI4 == null || specialJunkI4.trim().isEmpty()) {
                this.specialJunkI4 = Optional.empty();
            } else {
                this.specialJunkI4 = Optional.of(specialJunkI4.trim());
            }
            return this;
        }

        public Builder parseSpecialJunkI5(final String specialJunkI5) throws BadConfigException {
            if (specialJunkI5 == null || specialJunkI5.trim().isEmpty()) {
                this.specialJunkI5 = Optional.empty();
            } else {
                this.specialJunkI5 = Optional.of(specialJunkI5.trim());
            }
            return this;
        }

        public Builder parseHeaderProtectionKey(final String headerProtectionKey) throws BadConfigException {
            if (headerProtectionKey == null || headerProtectionKey.trim().isEmpty()) {
                this.headerProtectionKey = Optional.empty();
                return this;
            }
            try {
                return setHeaderProtectionKey(Key.fromBase64(headerProtectionKey.trim()));
            } catch (final KeyFormatException e) {
                throw new BadConfigException(Section.INTERFACE, Location.HEADER_PROTECTION_KEY, e);
            }
        }

        public Builder parseContentPaddingAddition(final String contentPaddingAddition) throws BadConfigException {
            return setContentPaddingAddition(contentPaddingAddition);
        }

        public Builder parseRekeyAfterTime(final String rekeyAfterTime) throws BadConfigException {
            return setRekeyAfterTime(rekeyAfterTime);
        }

        public Builder parseRekeyTimeout(final String rekeyTimeout) throws BadConfigException {
            return setRekeyTimeout(rekeyTimeout);
        }

        public Builder parseRejectAfterTime(final String rejectAfterTime) throws BadConfigException {
            return setRejectAfterTime(rejectAfterTime);
        }

        public Builder parseKeepaliveTimeout(final String keepaliveTimeout) throws BadConfigException {
            return setKeepaliveTimeout(keepaliveTimeout);
        }

        public Builder parseMaxHandshakeAttempts(final String maxHandshakeAttempts) throws BadConfigException {
            return setMaxHandshakeAttempts(maxHandshakeAttempts);
        }

        public Builder parseRandomTrailers(final String randomTrailers) throws BadConfigException {
            return setRandomTrailers(randomTrailers);
        }

        public Builder parseDisableCookies(final String disableCookies) throws BadConfigException {
            return setDisableCookies(disableCookies);
        }

        public Builder parseTcpOverUdp(final String value) throws BadConfigException {
            return setTcpOverUdp(value);
        }

        public Builder parseUdpOverTcp(final String value) throws BadConfigException {
            return setUdpOverTcp(value);
        }

        public Builder parsePrivateKey(final String privateKey) throws BadConfigException {
            try {
                return setKeyPair(new KeyPair(Key.fromBase64(privateKey)));
            } catch (final KeyFormatException e) {
                throw new BadConfigException(Section.INTERFACE, Location.PRIVATE_KEY, e);
            }
        }

        public Builder setKeyPair(final KeyPair keyPair) {
            this.keyPair = keyPair;
            return this;
        }

        public Builder setListenPort(final int listenPort) throws BadConfigException {
            if (listenPort < MIN_UDP_PORT || listenPort > MAX_UDP_PORT)
                throw new BadConfigException(Section.INTERFACE, Location.LISTEN_PORT,
                        Reason.INVALID_VALUE, String.valueOf(listenPort));
            this.listenPort = listenPort == 0 ? Optional.empty() : Optional.of(listenPort);
            return this;
        }

        public Builder setMtu(final int mtu) throws BadConfigException {
            if (mtu < 0)
                throw new BadConfigException(Section.INTERFACE, Location.MTU,
                        Reason.INVALID_VALUE, String.valueOf(mtu));
            this.mtu = mtu == 0 ? Optional.empty() : Optional.of(mtu);
            return this;
        }

        public Builder setJunkPacketCount(final int junkPacketCount) throws BadConfigException {
            if (junkPacketCount < 0)
                throw new BadConfigException(Section.INTERFACE, Location.JUNK_PACKET_COUNT,
                        Reason.INVALID_VALUE, String.valueOf(junkPacketCount));
            this.junkPacketCount = junkPacketCount == 0 ? Optional.empty() : Optional.of(junkPacketCount);
            return this;
        }

        public Builder setJunkPacketMinSize(final int junkPacketMinSize) throws BadConfigException {
            if (junkPacketMinSize < 0)
                throw new BadConfigException(Section.INTERFACE, Location.JUNK_PACKET_MIN_SIZE,
                        Reason.INVALID_VALUE, String.valueOf(junkPacketMinSize));
            this.junkPacketMinSize = junkPacketMinSize == 0 ? Optional.empty() : Optional.of(junkPacketMinSize);
            return this;
        }

        public Builder setJunkPacketMaxSize(final int junkPacketMaxSize) throws BadConfigException {
            if (junkPacketMaxSize < 0)
                throw new BadConfigException(Section.INTERFACE, Location.JUNK_PACKET_MAX_SIZE,
                        Reason.INVALID_VALUE, String.valueOf(junkPacketMaxSize));
            this.junkPacketMaxSize = junkPacketMaxSize == 0 ? Optional.empty() : Optional.of(junkPacketMaxSize);
            return this;
        }

        public Builder setInitPacketJunkSize(final int initPacketJunkSize) throws BadConfigException {
            if (initPacketJunkSize < 0)
                throw new BadConfigException(Section.INTERFACE, Location.INIT_PACKET_JUNK_SIZE,
                        Reason.INVALID_VALUE, String.valueOf(initPacketJunkSize));
            this.initPacketJunkSize = initPacketJunkSize == 0 ? Optional.empty() : Optional.of(initPacketJunkSize);
            return this;
        }

        public Builder setResponsePacketJunkSize(final int responsePacketJunkSize) throws BadConfigException {
            if (responsePacketJunkSize < 0)
                throw new BadConfigException(Section.INTERFACE, Location.RESPONSE_PACKET_JUNK_SIZE,
                        Reason.INVALID_VALUE, String.valueOf(responsePacketJunkSize));
            this.responsePacketJunkSize = responsePacketJunkSize == 0 ? Optional.empty() : Optional.of(responsePacketJunkSize);
            return this;
        }

        public Builder setCookieReplyPacketJunkSize(final int cookieReplyPacketJunkSize) throws BadConfigException {
            if (cookieReplyPacketJunkSize < 0)
                throw new BadConfigException(Section.INTERFACE, Location.COOKIE_REPLY_PACKET_JUNK_SIZE,
                        Reason.INVALID_VALUE, String.valueOf(cookieReplyPacketJunkSize));
            this.cookieReplyPacketJunkSize = cookieReplyPacketJunkSize == 0 ? Optional.empty() : Optional.of(cookieReplyPacketJunkSize);
            return this;
        }

        public Builder setTransportPacketJunkSize(final int transportPacketJunkSize) throws BadConfigException {
            if (transportPacketJunkSize < 0)
                throw new BadConfigException(Section.INTERFACE, Location.TRANSPORT_PACKET_JUNK_SIZE,
                        Reason.INVALID_VALUE, String.valueOf(transportPacketJunkSize));
            this.transportPacketJunkSize = transportPacketJunkSize == 0 ? Optional.empty() : Optional.of(transportPacketJunkSize);
            return this;
        }

        public Builder setInitPacketMagicHeader(final String initPacketMagicHeader) throws BadConfigException {
            if (initPacketMagicHeader == null || initPacketMagicHeader.trim().isEmpty()) {
                this.initPacketMagicHeader = Optional.empty();
            } else {
                this.initPacketMagicHeader = Optional.of(initPacketMagicHeader.trim());
            }
            return this;
        }

        public Builder setResponsePacketMagicHeader(final String responsePacketMagicHeader) throws BadConfigException {
            if (responsePacketMagicHeader == null || responsePacketMagicHeader.trim().isEmpty()) {
                this.responsePacketMagicHeader = Optional.empty();
            } else {
                this.responsePacketMagicHeader = Optional.of(responsePacketMagicHeader.trim());
            }
            return this;
        }

        public Builder setUnderloadPacketMagicHeader(final String underloadPacketMagicHeader) throws BadConfigException {
            if (underloadPacketMagicHeader == null || underloadPacketMagicHeader.trim().isEmpty()) {
                this.underloadPacketMagicHeader = Optional.empty();
            } else {
                this.underloadPacketMagicHeader = Optional.of(underloadPacketMagicHeader.trim());
            }
            return this;
        }

        public Builder setTransportPacketMagicHeader(final String transportPacketMagicHeader) throws BadConfigException {
            if (transportPacketMagicHeader == null || transportPacketMagicHeader.trim().isEmpty()) {
                this.transportPacketMagicHeader = Optional.empty();
            } else {
                this.transportPacketMagicHeader = Optional.of(transportPacketMagicHeader.trim());
            }
            return this;
        }

        public Builder setSpecialJunkI1(final String specialJunkI1) throws BadConfigException {
            if (specialJunkI1 == null || specialJunkI1.trim().isEmpty()) {
                this.specialJunkI1 = Optional.empty();
            } else {
                this.specialJunkI1 = Optional.of(specialJunkI1.trim());
            }
            return this;
        }

        public Builder setSpecialJunkI2(final String specialJunkI2) throws BadConfigException {
            if (specialJunkI2 == null || specialJunkI2.trim().isEmpty()) {
                this.specialJunkI2 = Optional.empty();
            } else {
                this.specialJunkI2 = Optional.of(specialJunkI2.trim());
            }
            return this;
        }

        public Builder setSpecialJunkI3(final String specialJunkI3) throws BadConfigException {
            if (specialJunkI3 == null || specialJunkI3.trim().isEmpty()) {
                this.specialJunkI3 = Optional.empty();
            } else {
                this.specialJunkI3 = Optional.of(specialJunkI3.trim());
            }
            return this;
        }

        public Builder setSpecialJunkI4(final String specialJunkI4) throws BadConfigException {
            if (specialJunkI4 == null || specialJunkI4.trim().isEmpty()) {
                this.specialJunkI4 = Optional.empty();
            } else {
                this.specialJunkI4 = Optional.of(specialJunkI4.trim());
            }
            return this;
        }

        public Builder setSpecialJunkI5(final String specialJunkI5) throws BadConfigException {
            if (specialJunkI5 == null || specialJunkI5.trim().isEmpty()) {
                this.specialJunkI5 = Optional.empty();
            } else {
                this.specialJunkI5 = Optional.of(specialJunkI5.trim());
            }
            return this;
        }

        /**
         * Sets the host name to impersonate, replacing I1 with the tag that
         * carries it.
         *
         * A pasted URL is accepted: {@code https://www.example.com/path}
         * becomes {@code www.example.com}. The scheme is dropped, not added —
         * the setting names a TLS {@code server_name}, which is a bare host.
         *
         * @param fakeSni a host name, or an http(s) URL naming one
         * @throws BadConfigException if the value cannot be a host name
         */
        public Builder setFakeSni(final String fakeSni) throws BadConfigException {
            if (fakeSni == null || fakeSni.trim().isEmpty()) {
                this.fakeSni = Optional.empty();
                return this;
            }
            final String host = normalizeFakeSni(fakeSni);
            validateFakeSni(host, fakeSni);
            this.fakeSni = Optional.of(host);
            // One I1 slot: the name and a hand-written I1 cannot both win.
            // The setting is the more specific intent, so it takes the slot
            // rather than silently losing to whatever I1 was parsed earlier.
            this.specialJunkI1 = Optional.empty();
            return this;
        }

        /**
         * Parses the {@code FakeSni} config attribute.
         *
         * @param fakeSni a host name, or an http(s) URL naming one
         * @throws BadConfigException if the value cannot be a host name
         */
        public Builder parseFakeSni(final String fakeSni) throws BadConfigException {
            return setFakeSni(fakeSni);
        }

        /**
         * Strips the part of a pasted URL that a TLS {@code server_name} never
         * carries: scheme, credentials, port, path, query and fragment.
         */
        private static String normalizeFakeSni(final String input) {
            String host = input.trim();
            if (host.regionMatches(true, 0, "https://", 0, 8)) {
                host = host.substring(8);
            } else if (host.regionMatches(true, 0, "http://", 0, 7)) {
                host = host.substring(7);
            }
            for (int i = 0; i < host.length(); i++) {
                final char c = host.charAt(i);
                if (c == '/' || c == '?' || c == '#') {
                    host = host.substring(0, i);
                    break;
                }
            }
            final int at = host.lastIndexOf('@');
            if (at >= 0) {
                host = host.substring(at + 1);
            }
            final int colon = host.lastIndexOf(':');
            if (colon > 0 && colon > host.lastIndexOf(']')) {
                final String port = host.substring(colon + 1);
                boolean digits = !port.isEmpty();
                for (int i = 0; i < port.length(); i++) {
                    digits &= Character.isDigit(port.charAt(i)) && port.charAt(i) < 128;
                }
                if (digits) {
                    host = host.substring(0, colon);
                }
            }
            return host;
        }

        /**
         * Checks what the engine's own validation checks, so a bad name is
         * reported next to the field instead of when the tunnel fails to come
         * up. The engine repeats these checks on the UAPI value.
         */
        private static void validateFakeSni(final String host, final String original)
                throws BadConfigException {
            if (host.isEmpty()) {
                throw new BadConfigException(Section.INTERFACE, Location.FAKE_SNI,
                        Reason.INVALID_VALUE, "the name is empty");
            }
            if (host.length() > 253) {
                throw new BadConfigException(Section.INTERFACE, Location.FAKE_SNI,
                        Reason.INVALID_VALUE, "the name is longer than 253 bytes");
            }
            final String bare = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
            if (isIpLiteral(bare)) {
                throw new BadConfigException(Section.INTERFACE, Location.FAKE_SNI,
                        Reason.INVALID_VALUE,
                        "an IP address cannot be used as a server name");
            }
            if (bare.indexOf('.') < 0) {
                throw new BadConfigException(Section.INTERFACE, Location.FAKE_SNI,
                        Reason.INVALID_VALUE,
                        "the name needs a dot, for example www.example.com");
            }
            for (final String label : bare.split("\\.", -1)) {
                if (label.isEmpty() || label.length() > 63) {
                    throw new BadConfigException(Section.INTERFACE, Location.FAKE_SNI,
                            Reason.INVALID_VALUE, "an address label is empty or too long");
                }
                if (label.startsWith("-") || label.endsWith("-")) {
                    throw new BadConfigException(Section.INTERFACE, Location.FAKE_SNI,
                            Reason.INVALID_VALUE, "a label starts or ends with a hyphen");
                }
                for (int i = 0; i < label.length(); i++) {
                    final char c = label.charAt(i);
                    final boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                            || (c >= '0' && c <= '9') || c == '-';
                    if (!ok) {
                        throw new BadConfigException(Section.INTERFACE, Location.FAKE_SNI,
                                Reason.INVALID_VALUE,
                                "only letters, digits and hyphens are allowed; use the xn-- form for other names");
                    }
                }
            }
        }

        /** Dotted-quad IPv4, or anything with a colon (an IPv6 literal). */
        private static boolean isIpLiteral(final String host) {
            if (host.indexOf(':') >= 0) {
                return true;
            }
            final String[] parts = host.split("\\.", -1);
            if (parts.length != 4) {
                return false;
            }
            for (final String part : parts) {
                if (part.isEmpty() || part.length() > 3) {
                    return false;
                }
                for (int i = 0; i < part.length(); i++) {
                    if (!Character.isDigit(part.charAt(i))) {
                        return false;
                    }
                }
            }
            return true;
        }

        public Builder setHeaderProtectionKey(final Key headerProtectionKey) {
            this.headerProtectionKey = Optional.of(headerProtectionKey);
            return this;
        }

        public Builder setContentPaddingAddition(final String contentPaddingAddition) throws BadConfigException {
            if (contentPaddingAddition == null || contentPaddingAddition.trim().isEmpty()) {
                this.contentPaddingAddition = Optional.empty();
            } else {
                this.contentPaddingAddition = Optional.of(contentPaddingAddition.trim());
            }
            return this;
        }

        public Builder setRekeyAfterTime(final String rekeyAfterTime) throws BadConfigException {
            if (rekeyAfterTime == null || rekeyAfterTime.trim().isEmpty()) {
                this.rekeyAfterTime = Optional.empty();
            } else {
                this.rekeyAfterTime = Optional.of(rekeyAfterTime.trim());
            }
            return this;
        }

        public Builder setRekeyTimeout(final String rekeyTimeout) throws BadConfigException {
            if (rekeyTimeout == null || rekeyTimeout.trim().isEmpty()) {
                this.rekeyTimeout = Optional.empty();
            } else {
                this.rekeyTimeout = Optional.of(rekeyTimeout.trim());
            }
            return this;
        }

        public Builder setRejectAfterTime(final String rejectAfterTime) throws BadConfigException {
            if (rejectAfterTime == null || rejectAfterTime.trim().isEmpty()) {
                this.rejectAfterTime = Optional.empty();
            } else {
                this.rejectAfterTime = Optional.of(rejectAfterTime.trim());
            }
            return this;
        }

        public Builder setKeepaliveTimeout(final String keepaliveTimeout) throws BadConfigException {
            if (keepaliveTimeout == null || keepaliveTimeout.trim().isEmpty()) {
                this.keepaliveTimeout = Optional.empty();
            } else {
                this.keepaliveTimeout = Optional.of(keepaliveTimeout.trim());
            }
            return this;
        }

        public Builder setMaxHandshakeAttempts(final String maxHandshakeAttempts) throws BadConfigException {
            if (maxHandshakeAttempts == null || maxHandshakeAttempts.trim().isEmpty()) {
                this.maxHandshakeAttempts = Optional.empty();
            } else {
                this.maxHandshakeAttempts = Optional.of(maxHandshakeAttempts.trim());
            }
            return this;
        }

        public Builder setRandomTrailers(final String randomTrailers) throws BadConfigException {
            if (randomTrailers == null || randomTrailers.trim().isEmpty()) {
                this.randomTrailers = Optional.empty();
            } else {
                this.randomTrailers = Optional.of(randomTrailers.trim());
            }
            return this;
        }

        public Builder setDisableCookies(final String disableCookies) throws BadConfigException {
            if (disableCookies == null || disableCookies.trim().isEmpty()) {
                this.disableCookies = Optional.empty();
            } else {
                this.disableCookies = Optional.of(disableCookies.trim());
            }
            return this;
        }

        public Builder setTcpOverUdp(final String value) throws BadConfigException {
            parseSwitch("TcpOverUdp", value);
            this.tcpOverUdp = value == null || value.trim().isEmpty() ? Optional.empty() : Optional.of(value.trim());
            return this;
        }

        public Builder setUdpOverTcp(final String value) throws BadConfigException {
            parseSwitch("UdpOverTcp", value);
            this.udpOverTcp = value == null || value.trim().isEmpty() ? Optional.empty() : Optional.of(value.trim());
            return this;
        }

        /**
         * The two switches are opposites: TCP-over-UDP is the safe direction
         * (no wire change), UDP-over-TCP must be used with caution. Reject the
         * combination here so the user gets a config error instead of a tunnel
         * that silently prefers one of them.
         */
        private static void parseSwitch(final String name, final String value) throws BadConfigException {
            if (value == null || value.trim().isEmpty()) {
                return;
            }
            final String v = value.trim().toLowerCase(Locale.ENGLISH);
            if (!"on".equals(v) && !"off".equals(v) && !"1".equals(v) && !"0".equals(v)
                    && !"true".equals(v) && !"false".equals(v)) {
                throw new BadConfigException(Section.INTERFACE, Location.TOP_LEVEL,
                        Reason.SYNTAX_ERROR, name + " = " + value);
            }
        }
    }
}
