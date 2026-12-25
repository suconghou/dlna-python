from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import select
import signal
import socket
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass
from email.utils import formatdate
from html import escape as htmlEncode
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib import error, parse, request
from uuid import uuid4

# 局域网设备请求绕过系统代理。
_opener = request.build_opener(request.ProxyHandler({}))
MAX_XML_SIZE = 2 * 1024 * 1024
SSDP_ADDR = ('239.255.255.250', 1900)
RENDERER = 'urn:schemas-upnp-org:device:MediaRenderer:1'
SERVICE = 'urn:schemas-upnp-org:service:'
SERVICES = ('AVTransport', 'RenderingControl', 'ConnectionManager')
UDN = 'uuid:' + str(uuid4())
TARGETS = ('upnp:rootdevice', UDN, RENDERER) + tuple(SERVICE + s + ':1' for s in SERVICES)
player = ["ffplay", "-fs", "-autoexit"]  # or ["mpv", "--fullscreen"]
rendering_control = {'SetMute', 'GetMute', 'SetVolume', 'GetVolume'}


def getLocalIp():
    # 使用组播路由对应的网卡，查询路由不发送数据包。
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(SSDP_ADDR)
            return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"


def httpUrl(url):
    parts = parse.urlsplit(url)
    if (
        parts.scheme not in ('http', 'https')
        or not parts.hostname
        or parts.port == 0
        or re.search(r'[\s\\\x00-\x1f\x7f]', url)
    ):
        raise ValueError('需要有效的 HTTP 或 HTTPS 地址')
    return url


def checkFault(data):
    try:
        fault = ET.fromstring(data).find('.//{*}Fault')
    except (ET.ParseError, LookupError, ValueError):
        # 部分设备操作成功时返回空内容或纯文本。
        return
    if fault is not None:
        raise ValueError(
            fault.findtext('.//{*}errorDescription')
            or fault.findtext('{*}faultstring')
            or '设备拒绝操作'
        )


def _httpOpen(req, timeout=10):
    try:
        with _opener.open(req, timeout=timeout) as res:
            data = res.read(MAX_XML_SIZE + 1)
            if len(data) > MAX_XML_SIZE:
                raise ValueError('设备响应过大')
            return data
    except error.HTTPError as exc:
        with exc:
            if exc.code == 500:
                checkFault(exc.read(MAX_XML_SIZE))
        raise


def soapEnvelope(serviceType, action, inner):
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        f'<s:Body><u:{action} xmlns:u="{serviceType}">{inner}</u:{action}></s:Body></s:Envelope>'
    )


def xmlFields(values):
    return ''.join(f'<{key}>{htmlEncode(str(value))}</{key}>' for key, value in values.items())


def usn(target):
    return UDN if target == UDN else UDN + '::' + target


class XmlReplay:
    def __init__(self, ip, port, name):
        self.ip = ip
        self.port = port
        self.name = name

    def alive(self, target=RENDERER):
        return '\r\n'.join(
            [
                'HTTP/1.1 200 OK',
                'CACHE-CONTROL: max-age=60',
                'EXT:',
                'DATE: ' + formatdate(usegmt=True),
                f'LOCATION: http://{self.ip}:{self.port}/dlna/info.xml',
                'SERVER: Python/3 UPnP/1.0 DLNA/1.0',
                'ST: ' + target,
                'USN: ' + usn(target),
                '',
                '',
            ]
        )

    def desc(self):
        return f'''<root
    xmlns="urn:schemas-upnp-org:device-1-0">
    <specVersion>
        <major>1</major>
        <minor>0</minor>
    </specVersion>
    <URLBase>http://{self.ip}:{self.port}/</URLBase>
    <device>
        <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
        <friendlyName>{htmlEncode(self.name)}</friendlyName>
        <manufacturer>python dlna server</manufacturer>
        <manufacturerURL>https://github.com/suconghou/dlna-python</manufacturerURL>
        <modelDescription>python dlna</modelDescription>
        <modelName>python dlna</modelName>
        <modelURL>https://github.com/suconghou/dlna-python</modelURL>
        <UDN>{UDN}</UDN>
        <UPC>000000000000</UPC>
        <serviceList>
            <service>
                <serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType>
                <serviceId>urn:upnp-org:serviceId:AVTransport</serviceId>
                <SCPDURL>/dlna/AVTransport_scpd.xml</SCPDURL>
                <controlURL>/dlna/_urn:schemas-upnp-org:service:AVTransport_control</controlURL>
                <eventSubURL>/dlna/_urn:schemas-upnp-org:service:AVTransport_event</eventSubURL>
            </service>
            <service>
                <serviceType>urn:schemas-upnp-org:service:RenderingControl:1</serviceType>
                <serviceId>urn:upnp-org:serviceId:RenderingControl</serviceId>
                <SCPDURL>/dlna/RenderingControl_scpd.xml</SCPDURL>
                <controlURL>/dlna/_urn:schemas-upnp-org:service:RenderingControl_control</controlURL>
                <eventSubURL>/dlna/_urn:schemas-upnp-org:service:RenderingControl_event</eventSubURL>
            </service>
            <service>
                <serviceType>urn:schemas-upnp-org:service:ConnectionManager:1</serviceType>
                <serviceId>urn:upnp-org:serviceId:ConnectionManager</serviceId>
                <SCPDURL>/dlna/ConnectionManager_scpd.xml</SCPDURL>
                <controlURL>/dlna/_urn:schemas-upnp-org:service:ConnectionManager_control</controlURL>
                <eventSubURL>/dlna/_urn:schemas-upnp-org:service:ConnectionManager_event</eventSubURL>
            </service>
        </serviceList>
        <presentationURL>/</presentationURL>
    </device>
</root>'''

    def actionResp(self, action, service='AVTransport', inner=''):
        return soapEnvelope(SERVICE + service + ':1', action + 'Response', inner)

    def AVTransport_scpd(self):
        text = '''<?xml version="1.0" encoding="utf-8"?>
<scpd xmlns="urn:schemas-upnp-org:service-1-0">
  <specVersion>
    <major>1</major>
    <minor>0</minor>
  </specVersion>
  <actionList>
    <action>
      <name>Play</name>
      <argumentList>
        <argument>
          <name>InstanceID</name>
          <direction>in</direction>
          <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
        </argument>
        <argument>
          <name>Speed</name>
          <direction>in</direction>
          <relatedStateVariable>TransportPlaySpeed</relatedStateVariable>
        </argument>
      </argumentList>
    </action>
    <action>
      <name>Stop</name>
      <argumentList>
        <argument>
          <name>InstanceID</name>
          <direction>in</direction>
          <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
        </argument>
      </argumentList>
    </action>
    <action>
      <name>GetMediaInfo</name>
      <argumentList>
        <argument>
          <name>InstanceID</name>
          <direction>in</direction>
          <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
        </argument>
        <argument>
          <name>NrTracks</name>
          <direction>out</direction>
          <relatedStateVariable>NumberOfTracks</relatedStateVariable>
        </argument>
        <argument>
          <name>MediaDuration</name>
          <direction>out</direction>
          <relatedStateVariable>CurrentMediaDuration</relatedStateVariable>
        </argument>
        <argument>
          <name>CurrentURI</name>
          <direction>out</direction>
          <relatedStateVariable>AVTransportURI</relatedStateVariable>
        </argument>
        <argument>
          <name>CurrentURIMetaData</name>
          <direction>out</direction>
          <relatedStateVariable>AVTransportURIMetaData</relatedStateVariable>
        </argument>
        <argument>
          <name>NextURI</name>
          <direction>out</direction>
          <relatedStateVariable>NextAVTransportURI</relatedStateVariable>
        </argument>
        <argument>
          <name>NextURIMetaData</name>
          <direction>out</direction>
          <relatedStateVariable>NextAVTransportURIMetaData</relatedStateVariable>
        </argument>
        <argument>
          <name>PlayMedium</name>
          <direction>out</direction>
          <relatedStateVariable>PlaybackStorageMedium</relatedStateVariable>
        </argument>
        <argument>
          <name>RecordMedium</name>
          <direction>out</direction>
          <relatedStateVariable>RecordStorageMedium</relatedStateVariable>
        </argument>
        <argument>
          <name>WriteStatus</name>
          <direction>out</direction>
          <relatedStateVariable>RecordMediumWriteStatus</relatedStateVariable>
        </argument>
      </argumentList>
    </action>
    <action>
      <name>SetAVTransportURI</name>
      <argumentList>
        <argument>
          <name>InstanceID</name>
          <direction>in</direction>
          <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
        </argument>
        <argument>
          <name>CurrentURI</name>
          <direction>in</direction>
          <relatedStateVariable>AVTransportURI</relatedStateVariable>
        </argument>
        <argument>
          <name>CurrentURIMetaData</name>
          <direction>in</direction>
          <relatedStateVariable>AVTransportURIMetaData</relatedStateVariable>
        </argument>
      </argumentList>
    </action>
    <action>
      <name>GetTransportInfo</name>
      <argumentList>
        <argument>
          <name>InstanceID</name>
          <direction>in</direction>
          <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
        </argument>
        <argument>
          <name>CurrentTransportState</name>
          <direction>out</direction>
          <relatedStateVariable>TransportState</relatedStateVariable>
        </argument>
        <argument>
          <name>CurrentTransportStatus</name>
          <direction>out</direction>
          <relatedStateVariable>TransportStatus</relatedStateVariable>
        </argument>
        <argument>
          <name>CurrentSpeed</name>
          <direction>out</direction>
          <relatedStateVariable>TransportPlaySpeed</relatedStateVariable>
        </argument>
      </argumentList>
    </action>
    <action>
      <name>Pause</name>
      <argumentList>
        <argument>
          <name>InstanceID</name>
          <direction>in</direction>
          <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
        </argument>
      </argumentList>
    </action>
    <action>
      <name>Seek</name>
      <argumentList>
        <argument>
          <name>InstanceID</name>
          <direction>in</direction>
          <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
        </argument>
        <argument>
          <name>Unit</name>
          <direction>in</direction>
          <relatedStateVariable>A_ARG_TYPE_SeekMode</relatedStateVariable>
        </argument>
        <argument>
          <name>Target</name>
          <direction>in</direction>
          <relatedStateVariable>A_ARG_TYPE_SeekTarget</relatedStateVariable>
        </argument>
      </argumentList>
    </action>
    <action>
      <name>GetCurrentTransportActions</name>
      <argumentList>
        <argument>
          <name>InstanceID</name>
          <direction>in</direction>
          <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
        </argument>
        <argument>
          <name>Actions</name>
          <direction>out</direction>
          <relatedStateVariable>CurrentTransportActions</relatedStateVariable>
        </argument>
      </argumentList>
    </action>
    <action>
      <name>GetPositionInfo</name>
      <argumentList>
        <argument>
          <name>InstanceID</name>
          <direction>in</direction>
          <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
        </argument>
        <argument>
          <name>Track</name>
          <direction>out</direction>
          <relatedStateVariable>CurrentTrack</relatedStateVariable>
        </argument>
        <argument>
          <name>TrackDuration</name>
          <direction>out</direction>
          <relatedStateVariable>CurrentTrackDuration</relatedStateVariable>
        </argument>
        <argument>
          <name>TrackMetaData</name>
          <direction>out</direction>
          <relatedStateVariable>CurrentTrackMetaData</relatedStateVariable>
        </argument>
        <argument>
          <name>TrackURI</name>
          <direction>out</direction>
          <relatedStateVariable>CurrentTrackURI</relatedStateVariable>
        </argument>
        <argument>
          <name>RelTime</name>
          <direction>out</direction>
          <relatedStateVariable>RelativeTimePosition</relatedStateVariable>
        </argument>
        <argument>
          <name>AbsTime</name>
          <direction>out</direction>
          <relatedStateVariable>AbsoluteTimePosition</relatedStateVariable>
        </argument>
        <argument>
          <name>RelCount</name>
          <direction>out</direction>
          <relatedStateVariable>RelativeCounterPosition</relatedStateVariable>
        </argument>
        <argument>
          <name>AbsCount</name>
          <direction>out</direction>
          <relatedStateVariable>AbsoluteCounterPosition</relatedStateVariable>
        </argument>
      </argumentList>
    </action>
  </actionList>
  <serviceStateTable>
    <stateVariable sendEvents="no">
      <name>TransportState</name>
      <dataType>string</dataType>
      <allowedValueList>
        <allowedValue>STOPPED</allowedValue>
        <allowedValue>PAUSED_PLAYBACK</allowedValue>
        <allowedValue>PLAYING</allowedValue>
        <allowedValue>TRANSITIONING</allowedValue>
        <allowedValue>NO_MEDIA_PRESENT</allowedValue>
      </allowedValueList>
      <defaultValue>NO_MEDIA_PRESENT</defaultValue>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>TransportStatus</name>
      <dataType>string</dataType>
      <allowedValueList>
        <allowedValue>OK</allowedValue>
        <allowedValue>ERROR_OCCURRED</allowedValue>
      </allowedValueList>
      <defaultValue>OK</defaultValue>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>TransportPlaySpeed</name>
      <dataType>string</dataType>
      <defaultValue>1</defaultValue>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>NumberOfTracks</name>
      <dataType>ui4</dataType>
      <allowedValueRange>
        <minimum>0</minimum>
        <maximum>4294967295</maximum>
      </allowedValueRange>
      <defaultValue>0</defaultValue>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>CurrentMediaDuration</name>
      <dataType>string</dataType>
      <defaultValue>00:00:00</defaultValue>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>AVTransportURI</name>
      <dataType>string</dataType>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>AVTransportURIMetaData</name>
      <dataType>string</dataType>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>PlaybackStorageMedium</name>
      <dataType>string</dataType>
      <allowedValueList>
        <allowedValue>NONE</allowedValue>
        <allowedValue>NETWORK</allowedValue>
      </allowedValueList>
      <defaultValue>NONE</defaultValue>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>CurrentTrack</name>
      <dataType>ui4</dataType>
      <allowedValueRange>
        <minimum>0</minimum>
        <maximum>4294967295</maximum>
        <step>1</step>
      </allowedValueRange>
      <defaultValue>0</defaultValue>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>CurrentTrackDuration</name>
      <dataType>string</dataType>
      <defaultValue>00:00:00</defaultValue>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>CurrentTrackMetaData</name>
      <dataType>string</dataType>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>CurrentTrackURI</name>
      <dataType>string</dataType>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>RelativeTimePosition</name>
      <dataType>string</dataType>
      <defaultValue>00:00:00</defaultValue>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>AbsoluteTimePosition</name>
      <dataType>string</dataType>
      <defaultValue>00:00:00</defaultValue>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>NextAVTransportURI</name>
      <dataType>string</dataType>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>NextAVTransportURIMetaData</name>
      <dataType>string</dataType>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>CurrentTransportActions</name>
      <dataType>string</dataType>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>RecordStorageMedium</name>
      <dataType>string</dataType>
      <allowedValueList>
        <allowedValue>NOT_IMPLEMENTED</allowedValue>
      </allowedValueList>
      <defaultValue>NOT_IMPLEMENTED</defaultValue>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>RecordMediumWriteStatus</name>
      <dataType>string</dataType>
      <allowedValueList>
        <allowedValue>NOT_IMPLEMENTED</allowedValue>
      </allowedValueList>
      <defaultValue>NOT_IMPLEMENTED</defaultValue>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>RelativeCounterPosition</name>
      <dataType>i4</dataType>
      <defaultValue>2147483647</defaultValue>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>AbsoluteCounterPosition</name>
      <dataType>i4</dataType>
      <defaultValue>2147483647</defaultValue>
    </stateVariable>
    <stateVariable sendEvents="yes">
      <name>LastChange</name>
      <dataType>string</dataType>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>A_ARG_TYPE_InstanceID</name>
      <dataType>ui4</dataType>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>A_ARG_TYPE_SeekMode</name>
      <dataType>string</dataType>
      <allowedValueList>
        <allowedValue>REL_TIME</allowedValue>
        <allowedValue>ABS_TIME</allowedValue>
      </allowedValueList>
      <defaultValue>REL_TIME</defaultValue>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>A_ARG_TYPE_SeekTarget</name>
      <dataType>string</dataType>
    </stateVariable>
  </serviceStateTable>
</scpd>'''
        return text

    def RenderingControl_scpd(self):
        text = '''<scpd xmlns="urn:schemas-upnp-org:service-1-0">
    <specVersion>
        <major>1</major>
        <minor>0</minor>
    </specVersion>
    <actionList>
        <action>
            <name>GetMute</name>
            <argumentList>
                <argument>
                    <name>InstanceID</name>
                    <direction>in</direction>
                    <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
                </argument>
                <argument>
                    <name>Channel</name>
                    <direction>in</direction>
                    <relatedStateVariable>A_ARG_TYPE_Channel</relatedStateVariable>
                </argument>
                <argument>
                    <name>CurrentMute</name>
                    <direction>out</direction>
                    <relatedStateVariable>Mute</relatedStateVariable>
                </argument>
            </argumentList>
        </action>
        <action>
            <name>GetVolume</name>
            <argumentList>
                <argument>
                    <name>InstanceID</name>
                    <direction>in</direction>
                    <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
                </argument>
                <argument>
                    <name>Channel</name>
                    <direction>in</direction>
                    <relatedStateVariable>A_ARG_TYPE_Channel</relatedStateVariable>
                </argument>
                <argument>
                    <name>CurrentVolume</name>
                    <direction>out</direction>
                    <relatedStateVariable>Volume</relatedStateVariable>
                </argument>
            </argumentList>
        </action>
        <action>
            <name>GetVolumeDB</name>
            <argumentList>
                <argument>
                    <name>InstanceID</name>
                    <direction>in</direction>
                    <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
                </argument>
                <argument>
                    <name>Channel</name>
                    <direction>in</direction>
                    <relatedStateVariable>A_ARG_TYPE_Channel</relatedStateVariable>
                </argument>
                <argument>
                    <name>CurrentVolume</name>
                    <direction>out</direction>
                    <relatedStateVariable>VolumeDB</relatedStateVariable>
                </argument>
            </argumentList>
        </action>
        <action>
            <name>GetVolumeDBRange</name>
            <argumentList>
                <argument>
                    <name>InstanceID</name>
                    <direction>in</direction>
                    <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
                </argument>
                <argument>
                    <name>Channel</name>
                    <direction>in</direction>
                    <relatedStateVariable>A_ARG_TYPE_Channel</relatedStateVariable>
                </argument>
                <argument>
                    <name>MinValue</name>
                    <direction>out</direction>
                    <relatedStateVariable>VolumeDB</relatedStateVariable>
                </argument>
                <argument>
                    <name>MaxValue</name>
                    <direction>out</direction>
                    <relatedStateVariable>VolumeDB</relatedStateVariable>
                </argument>
            </argumentList>
        </action>
        <action>
            <name>ListPresets</name>
            <argumentList>
                <argument>
                    <name>InstanceID</name>
                    <direction>in</direction>
                    <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
                </argument>
                <argument>
                    <name>CurrentPresetNameList</name>
                    <direction>out</direction>
                    <relatedStateVariable>PresetNameList</relatedStateVariable>
                </argument>
            </argumentList>
        </action>
        <action>
            <name>SelectPreset</name>
            <argumentList>
                <argument>
                    <name>InstanceID</name>
                    <direction>in</direction>
                    <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
                </argument>
                <argument>
                    <name>PresetName</name>
                    <direction>in</direction>
                    <relatedStateVariable>A_ARG_TYPE_PresetName</relatedStateVariable>
                </argument>
            </argumentList>
        </action>
        <action>
            <name>SetMute</name>
            <argumentList>
                <argument>
                    <name>InstanceID</name>
                    <direction>in</direction>
                    <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
                </argument>
                <argument>
                    <name>Channel</name>
                    <direction>in</direction>
                    <relatedStateVariable>A_ARG_TYPE_Channel</relatedStateVariable>
                </argument>
                <argument>
                    <name>DesiredMute</name>
                    <direction>in</direction>
                    <relatedStateVariable>Mute</relatedStateVariable>
                </argument>
            </argumentList>
        </action>
        <action>
            <name>SetVolume</name>
            <argumentList>
                <argument>
                    <name>InstanceID</name>
                    <direction>in</direction>
                    <relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable>
                </argument>
                <argument>
                    <name>Channel</name>
                    <direction>in</direction>
                    <relatedStateVariable>A_ARG_TYPE_Channel</relatedStateVariable>
                </argument>
                <argument>
                    <name>DesiredVolume</name>
                    <direction>in</direction>
                    <relatedStateVariable>Volume</relatedStateVariable>
                </argument>
            </argumentList>
        </action>
    </actionList>
    <serviceStateTable>
        <stateVariable sendEvents="no">
            <name>GreenVideoGain</name>
            <dataType>ui2</dataType>
            <allowedValueRange>
                <minimum>0</minimum>
                <maximum>100</maximum>
                <step>1</step>
            </allowedValueRange>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>BlueVideoBlackLevel</name>
            <dataType>ui2</dataType>
            <allowedValueRange>
                <minimum>0</minimum>
                <maximum>100</maximum>
                <step>1</step>
            </allowedValueRange>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>VerticalKeystone</name>
            <dataType>i2</dataType>
            <allowedValueRange>
                <minimum>-32768</minimum>
                <maximum>32767</maximum>
                <step>1</step>
            </allowedValueRange>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>GreenVideoBlackLevel</name>
            <dataType>ui2</dataType>
            <allowedValueRange>
                <minimum>0</minimum>
                <maximum>100</maximum>
                <step>1</step>
            </allowedValueRange>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>Volume</name>
            <dataType>ui2</dataType>
            <allowedValueRange>
                <minimum>0</minimum>
                <maximum>100</maximum>
                <step>1</step>
            </allowedValueRange>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>Loudness</name>
            <dataType>boolean</dataType>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>A_ARG_TYPE_InstanceID</name>
            <dataType>ui4</dataType>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>RedVideoGain</name>
            <dataType>ui2</dataType>
            <allowedValueRange>
                <minimum>0</minimum>
                <maximum>100</maximum>
                <step>1</step>
            </allowedValueRange>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>ColorTemperature</name>
            <dataType>ui2</dataType>
            <allowedValueRange>
                <minimum>0</minimum>
                <maximum>65535</maximum>
                <step>1</step>
            </allowedValueRange>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>Sharpness</name>
            <dataType>ui2</dataType>
            <allowedValueRange>
                <minimum>0</minimum>
                <maximum>100</maximum>
                <step>1</step>
            </allowedValueRange>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>A_ARG_TYPE_PresetName</name>
            <dataType>string</dataType>
            <allowedValueList>
                <allowedValue>FactoryDefaults</allowedValue>
                <allowedValue>InstallationDefaults</allowedValue>
                <allowedValue>Vendor defined</allowedValue>
            </allowedValueList>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>RedVideoBlackLevel</name>
            <dataType>ui2</dataType>
            <allowedValueRange>
                <minimum>0</minimum>
                <maximum>100</maximum>
                <step>1</step>
            </allowedValueRange>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>BlueVideoGain</name>
            <dataType>ui2</dataType>
            <allowedValueRange>
                <minimum>0</minimum>
                <maximum>100</maximum>
                <step>1</step>
            </allowedValueRange>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>Mute</name>
            <dataType>boolean</dataType>
        </stateVariable>
        <stateVariable sendEvents="yes">
            <name>LastChange</name>
            <dataType>string</dataType>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>A_ARG_TYPE_Channel</name>
            <dataType>string</dataType>
            <allowedValueList>
                <allowedValue>Master</allowedValue>
                <allowedValue>LF</allowedValue>
                <allowedValue>RF</allowedValue>
            </allowedValueList>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>HorizontalKeystone</name>
            <dataType>i2</dataType>
            <allowedValueRange>
                <minimum>-32768</minimum>
                <maximum>32767</maximum>
                <step>1</step>
            </allowedValueRange>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>VolumeDB</name>
            <dataType>i2</dataType>
            <allowedValueRange>
                <minimum>-32768</minimum>
                <maximum>32767</maximum>
            </allowedValueRange>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>PresetNameList</name>
            <dataType>string</dataType>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>Contrast</name>
            <dataType>ui2</dataType>
            <allowedValueRange>
                <minimum>0</minimum>
                <maximum>100</maximum>
                <step>1</step>
            </allowedValueRange>
        </stateVariable>
        <stateVariable sendEvents="no">
            <name>Brightness</name>
            <dataType>ui2</dataType>
            <allowedValueRange>
                <minimum>0</minimum>
                <maximum>100</maximum>
                <step>1</step>
            </allowedValueRange>
        </stateVariable>
    </serviceStateTable>
</scpd>
'''
        return text

    def ConnectionManager_scpd(self):
        text = '''<?xml version="1.0" encoding="utf-8"?>
<scpd xmlns="urn:schemas-upnp-org:service-1-0">
  <specVersion>
    <major>1</major>
    <minor>0</minor>
  </specVersion>
  <actionList>
    <action>
      <name>GetProtocolInfo</name>
      <argumentList>
        <argument>
          <name>Source</name>
          <direction>out</direction>
          <relatedStateVariable>SourceProtocolInfo</relatedStateVariable>
        </argument>
        <argument>
          <name>Sink</name>
          <direction>out</direction>
          <relatedStateVariable>SinkProtocolInfo</relatedStateVariable>
        </argument>
      </argumentList>
    </action>
    <action>
      <name>GetCurrentConnectionIDs</name>
      <argumentList>
        <argument>
          <name>ConnectionIDs</name>
          <direction>out</direction>
          <relatedStateVariable>CurrentConnectionIDs</relatedStateVariable>
        </argument>
      </argumentList>
    </action>
    <action>
      <name>GetCurrentConnectionInfo</name>
      <argumentList>
        <argument>
          <name>ConnectionID</name>
          <direction>in</direction>
          <relatedStateVariable>A_ARG_TYPE_ConnectionID</relatedStateVariable>
        </argument>
        <argument>
          <name>RcsID</name>
          <direction>out</direction>
          <relatedStateVariable>A_ARG_TYPE_RcsID</relatedStateVariable>
        </argument>
        <argument>
          <name>AVTransportID</name>
          <direction>out</direction>
          <relatedStateVariable>A_ARG_TYPE_AVTransportID</relatedStateVariable>
        </argument>
        <argument>
          <name>ProtocolInfo</name>
          <direction>out</direction>
          <relatedStateVariable>A_ARG_TYPE_ProtocolInfo</relatedStateVariable>
        </argument>
        <argument>
          <name>PeerConnectionManager</name>
          <direction>out</direction>
          <relatedStateVariable>A_ARG_TYPE_ConnectionManager</relatedStateVariable>
        </argument>
        <argument>
          <name>PeerConnectionID</name>
          <direction>out</direction>
          <relatedStateVariable>A_ARG_TYPE_ConnectionID</relatedStateVariable>
        </argument>
        <argument>
          <name>Direction</name>
          <direction>out</direction>
          <relatedStateVariable>A_ARG_TYPE_Direction</relatedStateVariable>
        </argument>
        <argument>
          <name>Status</name>
          <direction>out</direction>
          <relatedStateVariable>A_ARG_TYPE_ConnectionStatus</relatedStateVariable>
        </argument>
      </argumentList>
    </action>
  </actionList>
  <serviceStateTable>
    <stateVariable sendEvents="yes">
      <name>SourceProtocolInfo</name>
      <dataType>string</dataType>
    </stateVariable>
    <stateVariable sendEvents="yes">
      <name>SinkProtocolInfo</name>
      <dataType>string</dataType>
    </stateVariable>
    <stateVariable sendEvents="yes">
      <name>CurrentConnectionIDs</name>
      <dataType>string</dataType>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>A_ARG_TYPE_ConnectionStatus</name>
      <dataType>string</dataType>
      <allowedValueList>
        <allowedValue>OK</allowedValue>
        <allowedValue>ContentFormatMismatch</allowedValue>
        <allowedValue>InsufficientBandwidth</allowedValue>
        <allowedValue>UnreliableChannel</allowedValue>
        <allowedValue>Unknown</allowedValue>
      </allowedValueList>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>A_ARG_TYPE_ConnectionManager</name>
      <dataType>string</dataType>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>A_ARG_TYPE_Direction</name>
      <dataType>string</dataType>
      <allowedValueList>
        <allowedValue>Input</allowedValue>
        <allowedValue>Output</allowedValue>
      </allowedValueList>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>A_ARG_TYPE_ProtocolInfo</name>
      <dataType>string</dataType>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>A_ARG_TYPE_ConnectionID</name>
      <dataType>i4</dataType>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>A_ARG_TYPE_AVTransportID</name>
      <dataType>i4</dataType>
    </stateVariable>
    <stateVariable sendEvents="no">
      <name>A_ARG_TYPE_RcsID</name>
      <dataType>i4</dataType>
    </stateVariable>
  </serviceStateTable>
</scpd>
'''
        return text


class xmlParser:
    def __init__(self, url, data):
        self.url = url
        self.data = data

    def parse(self):
        root = ET.fromstring(self.data)
        device = root.find('{*}device')
        if device is None:
            raise ValueError('无效的设备描述')
        # 缺少 URLBase 时，controlURL 相对于设备描述文件所在目录。
        base = (root.findtext('{*}URLBase') or '').strip()
        base = httpUrl(parse.urljoin(self.url, base or '.'))
        services = []
        for service in device.findall('{*}serviceList/{*}service'):
            services.append({el.tag.split('}')[-1]: (el.text or '').strip() for el in service})
        return {
            'URLBase': base,
            'device': {
                'deviceType': (device.findtext('{*}deviceType') or '').strip(),
                'friendlyName': (device.findtext('{*}friendlyName') or '').strip(),
                'serviceList': services,
            },
        }


class Device:
    def __init__(self, info):
        self.info = info
        self.lock = threading.Lock()
        self.services = {}
        for item in info['device']['serviceList']:
            match = re.fullmatch(
                r'urn:schemas-upnp-org:service:(AVTransport|RenderingControl):(\d+)',
                item.get('serviceType', ''),
            )
            if not match or not item.get('controlURL'):
                continue
            try:
                url = httpUrl(parse.urljoin(info['URLBase'], item['controlURL']))
            except ValueError:
                continue
            self.services[match[1]] = (url, match[0])
        info['canCast'] = 'AVTransport' in self.services

    def req(self, action, **params):
        name = 'RenderingControl' if action in rendering_control else 'AVTransport'
        if name not in self.services:
            raise ValueError('设备不支持 ' + name)
        url, serviceType = self.services[name]
        fields = xmlFields({'InstanceID': 0, **params})
        data = soapEnvelope(serviceType, action, fields).encode('utf-8')
        headers = {
            'Content-Type': 'text/xml; charset="utf-8"',
            'SOAPAction': f'"{serviceType}#{action}"',
            'User-Agent': 'UPnP/1.0',
        }
        result = _httpOpen(request.Request(url, data, headers))
        checkFault(result)
        return result

    def setPlayUrl(self, url):
        # 斗鱼tv的dlna server,只能指定直播间ID,必须是如下格式
        title = url
        douyu = re.match(r"^https?://(\d+)\?douyu$", url)
        if douyu:
            roomId = douyu.group(1)
            title = f"roomId = {roomId}, line = 0"
        meta = f'''<DIDL-Lite
    xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/"
    xmlns:upnp="urn:schemas-upnp-org:metadata-1-0/upnp/"
    xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmlns:sec="http://www.sec.co.kr/">
    <item id="false" parentID="1" restricted="0">
        <dc:title>{htmlEncode(title)}</dc:title>
        <dc:creator>unknown</dc:creator>
        <upnp:class>object.item.videoItem</upnp:class>
        <res protocolInfo="http-get:*:*:*">{htmlEncode(url)}</res>
    </item>
</DIDL-Lite>
'''
        return self.req('SetAVTransportURI', CurrentURI=url, CurrentURIMetaData=meta)

    def play(self):
        return self.req('Play', Speed=1)

    def pause(self):
        return self.req('Pause')

    def stop(self):
        return self.req('Stop')

    def seek(self, sk):
        return self.req('Seek', Unit='REL_TIME', Target=sk)

    def getPosition(self):
        return self.req('GetPositionInfo')

    def getDeviceCapabilities(self):
        return self.req('GetDeviceCapabilities')

    def getMediaInfo(self):
        return self.req('GetMediaInfo')

    def getCurrentTransportActions(self):
        return self.req('GetCurrentTransportActions')

    def getTransportInfo(self):
        return self.req('GetTransportInfo')

    def next(self):
        return self.req('Next')

    def previous(self):
        return self.req('Previous')

    def setPlayMode(self, playMode):
        return self.req('SetPlayMode', NewPlayMode=playMode)

    def getMute(self):
        return self.req('GetMute', Channel='Master')

    def mute(self, mute):
        return self.req('SetMute', Channel='Master', DesiredMute=int(bool(mute)))

    def getVolume(self):
        return self.req('GetVolume', Channel='Master')

    def volume(self, volume):
        return self.req('SetVolume', Channel='Master', DesiredVolume=volume)


@dataclass
class Discovery:
    udn: str
    expires: float
    refresh: float = 0
    device: Device | None = None


class Dlna:
    def __init__(self):
        self.devices = {}
        self.lock = threading.Lock()
        self.pool = ThreadPoolExecutor(max_workers=4)
        self.closed = threading.Event()

    def start(self):
        threading.Thread(target=self.listen, daemon=True).start()

    def close(self):
        with self.lock:
            self.closed.set()
            self.devices.clear()
        self.pool.shutdown(wait=False)

    def expire(self, now, udn=None):
        for url, entry in list(self.devices.items()):
            if entry.expires <= now or (udn and entry.udn == udn):
                del self.devices[url]

    def getInfos(self):
        with self.lock:
            self.expire(time.monotonic())
            return {url: entry.device.info for url, entry in self.devices.items() if entry.device}

    def getDevice(self, url):
        with self.lock:
            entry = self.devices.get(url)
            if entry and entry.expires > time.monotonic():
                return entry.device

    def describe(self, url, entry):
        # 设备描述请求不能阻塞 SSDP 收包。只缓存成功解析的结果。
        with self.lock:
            if self.devices.get(url) is not entry or entry.expires <= time.monotonic():
                return
        try:
            data = _httpOpen(url, timeout=5)
            device = Device(xmlParser(url, data).parse())
        except (OSError, HTTPException, ET.ParseError, LookupError, ValueError):
            with self.lock:
                entry.refresh = time.monotonic() + 5
            return
        with self.lock:
            if entry.device is None or entry.device.info != device.info:
                entry.device = device
            entry.refresh = time.monotonic() + 300

    def announce(self, headers):
        now = time.monotonic()
        udn = headers.get('USN', '').split('::')[0]
        if udn == UDN:
            return
        if headers.get('NTS', '').lower() == 'ssdp:byebye':
            with self.lock:
                self.expire(now, udn)
            return
        try:
            url = httpUrl(headers.get('LOCATION', ''))
        except ValueError:
            return
        age = re.search(
            r'max-age\s*=\s*(\d{1,9})\b', headers.get('CACHE-CONTROL', ''), re.IGNORECASE
        )
        expires = now + (min(int(age[1]), 1800) if age else 180)
        with self.lock:
            if self.closed.is_set():
                return
            self.expire(now)
            if expires <= now:
                self.devices.pop(url, None)
                return
            entry = self.devices.get(url)
            if entry is None:
                if len(self.devices) >= 128:
                    return
                entry = self.devices[url] = Discovery(udn, expires)
            entry.expires = expires
            if entry.refresh <= now:
                entry.refresh = float('inf')
                self.pool.submit(self.describe, url, entry)

    def receive(self, sock):
        data, address = sock.recvfrom(8192)
        lines = data.decode('utf-8', 'replace').splitlines()
        if not lines:
            return
        headers = {}
        for line in lines[1:]:
            key, sep, value = line.partition(':')
            if sep:
                headers[key.strip().upper()] = value.strip()
        first = lines[0].upper()
        if first.startswith(('HTTP/1.1 200', 'HTTP/1.0 200', 'NOTIFY ')):
            self.announce(headers)
        elif first.startswith('M-SEARCH '):
            st = headers.get('ST', '').lower()
            for target in TARGETS:
                if st in ('ssdp:all', target.lower()):
                    sock.sendto(xmlreplayer.alive(target).encode(), address)

    def advertise(self, sock):
        for target in ('ssdp:all', SERVICE + 'AVTransport:1', RENDERER):
            msg = (
                'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n'
                f'MAN: "ssdp:discover"\r\nMX: 3\r\nST: {target}\r\n\r\n'
            )
            sock.sendto(msg.encode(), SSDP_ADDR)
        for target in TARGETS:
            msg = (
                'NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n'
                f'CACHE-CONTROL: max-age=60\r\nLOCATION: http://{localIp}:{host[1]}/dlna/info.xml\r\n'
                f'NT: {target}\r\nNTS: ssdp:alive\r\nSERVER: Python/3 UPnP/1.0 DLNA/1.0\r\n'
                f'USN: {usn(target)}\r\n\r\n'
            )
            sock.sendto(msg.encode(), SSDP_ADDR)

    def listen(self):
        with (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as search,
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener,
        ):
            search.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
            sockets = [search]
            try:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if hasattr(socket, 'SO_REUSEPORT'):
                    try:
                        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                    except OSError:
                        pass
                listener.bind(('', SSDP_ADDR[1]))
                group = socket.inet_aton(SSDP_ADDR[0]) + socket.inet_aton('0.0.0.0')
                listener.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group)
                sockets.append(listener)
            except OSError as exc:
                print('SSDP 组播监听失败，继续主动搜索', exc)
            # 在两次搜索之间持续接收所有响应，网络断开时避免空转。
            deadline = 0
            while not self.closed.is_set():
                try:
                    if time.monotonic() >= deadline:
                        deadline = time.monotonic() + 15
                        self.advertise(search)
                    delay = max(0, deadline - time.monotonic())
                    ready, _, _ = select.select(sockets, [], [], min(delay, 1))
                    for sock in ready:
                        if not self.closed.is_set():
                            self.receive(sock)
                except OSError as exc:
                    print('SSDP 收发失败', exc)
                    time.sleep(1)


class SoapError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def parseTime(value):
    match = re.fullmatch(r'([0-9]{1,6}):([0-5][0-9]):([0-5][0-9])(?:\.[0-9]+)?', value)
    if not match:
        raise ValueError('时间格式应为 HH:MM:SS')
    h, m, s = map(int, match.groups())
    return h * 3600 + m * 60 + s


def formatTime(sec):
    sec = max(0, int(sec))
    return f'{sec // 3600:02d}:{(sec % 3600) // 60:02d}:{sec % 60:02d}'


def mediaDuration(meta, url):
    # 直播流和未提供时长的媒体使用零时长，避免伪造进度。
    if meta:
        try:
            for res in ET.fromstring(meta).iterfind('.//{*}res'):
                if res.get('duration') and (not res.text or res.text.strip() == url):
                    return parseTime(res.get('duration'))
        except (ET.ParseError, ValueError, LookupError):
            pass
    return 0


class LocalPlayer:
    def __init__(self):
        self.lock = threading.Lock()
        self.process = None
        self.url = ''
        self.meta = ''
        self.duration = 0
        self.started = 0
        self.paused = None
        self.volume = 100
        self.muted = False

    def state(self):
        if self.process and self.process.poll() is None:
            return 'PAUSED_PLAYBACK' if self.paused is not None else 'PLAYING'
        return 'STOPPED' if self.url else 'NO_MEDIA_PRESENT'

    def elapsed(self):
        if self.state() not in ('PLAYING', 'PAUSED_PLAYBACK'):
            return 0
        now = self.paused if self.paused is not None else time.monotonic()
        return max(0, now - self.started)

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=2)
        self.process = None
        self.paused = None

    def pause(self):
        if not hasattr(signal, 'SIGSTOP'):
            raise SoapError(701, 'Pause is unavailable on this platform')
        if self.state() == 'PLAYING':
            self.process.send_signal(signal.SIGSTOP)
            self.paused = time.monotonic()
        elif self.state() != 'PAUSED_PLAYBACK':
            raise SoapError(701, 'No active playback')

    def start(self, offset=0, paused=False):
        if not self.url:
            raise SoapError(701, 'No media present')
        # ffplay 无控制接口，跳转或修改音量时从指定位置重新打开媒体。
        args = player.copy()
        volume = 0 if self.muted else self.volume
        exe = os.path.splitext(os.path.basename(args[0]))[0].lower()
        if exe == 'ffplay':
            args.extend(['-volume', str(volume)])
            if offset:
                args.extend(['-ss', str(offset)])
        elif exe == 'mpv':
            args.extend(['--volume=' + str(volume), '--start=' + str(offset)])
        elif offset or volume != 100:
            raise SoapError(701, 'Unsupported player option')
        self.stop()
        self.process = subprocess.Popen(
            args + [self.url],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.started = time.monotonic() - offset
        if paused:
            self.pause()

    def transport(self, action, params):
        state = self.state()
        if action == 'GetTransportInfo':
            return {
                'CurrentTransportState': state,
                'CurrentTransportStatus': 'OK',
                'CurrentSpeed': 1,
            }
        if action == 'GetMediaInfo':
            return {
                'NrTracks': int(bool(self.url)),
                'MediaDuration': formatTime(self.duration),
                'CurrentURI': self.url,
                'CurrentURIMetaData': self.meta,
                'NextURI': '',
                'NextURIMetaData': '',
                'PlayMedium': 'NETWORK' if self.url else 'NONE',
                'RecordMedium': 'NOT_IMPLEMENTED',
                'WriteStatus': 'NOT_IMPLEMENTED',
            }
        if action == 'GetPositionInfo':
            elapsed = formatTime(self.elapsed())
            return {
                'Track': int(bool(self.url)),
                'TrackDuration': formatTime(self.duration),
                'TrackMetaData': self.meta,
                'TrackURI': self.url,
                'RelTime': elapsed,
                'AbsTime': elapsed,
                'RelCount': 2147483647,
                'AbsCount': 2147483647,
            }
        if action == 'GetCurrentTransportActions':
            actions = ['Play'] if self.url else []
            if state in ('PLAYING', 'PAUSED_PLAYBACK'):
                actions += ['Stop', 'Seek']
                if state == 'PLAYING' and hasattr(signal, 'SIGSTOP'):
                    actions.append('Pause')
            return {'Actions': ','.join(actions)}
        if action == 'GetDeviceCapabilities':
            return {
                'PlayMedia': 'NETWORK',
                'RecMedia': 'NOT_IMPLEMENTED',
                'RecQualityModes': 'NOT_IMPLEMENTED',
            }
        if action == 'GetTransportSettings':
            return {'PlayMode': 'NORMAL', 'RecQualityMode': 'NOT_IMPLEMENTED'}
        if action == 'SetAVTransportURI':
            url = httpUrl(params['CurrentURI'].strip())
            meta = params.get('CurrentURIMetaData', '')
            self.url, self.meta = url, meta
            self.duration = mediaDuration(meta, url)
            # 保持对只发送 SetAVTransportURI 的投屏端的兼容。
            self.start()
        elif action == 'Stop':
            self.stop()
        elif action == 'Pause':
            self.pause()
        elif action == 'Play':
            if state == 'PAUSED_PLAYBACK':
                self.process.send_signal(signal.SIGCONT)
                self.started += time.monotonic() - self.paused
                self.paused = None
            elif state != 'PLAYING':
                self.start()
        elif action == 'Seek':
            if params.get('Unit') not in ('REL_TIME', 'ABS_TIME'):
                raise SoapError(710, 'Seek mode not supported')
            target = parseTime(params['Target'])
            if self.duration and target > self.duration:
                raise SoapError(711, 'Illegal seek target')
            if state not in ('PLAYING', 'PAUSED_PLAYBACK'):
                raise SoapError(701, 'No active playback')
            self.start(target, state == 'PAUSED_PLAYBACK')
        elif action == 'SetPlayMode':
            if params['NewPlayMode'] != 'NORMAL':
                raise SoapError(712, 'Play mode not supported')
        else:
            raise SoapError(401, 'Invalid Action')
        return {}

    def rendering(self, action, params):
        if action == 'GetVolume':
            return {'CurrentVolume': self.volume}
        if action == 'GetMute':
            return {'CurrentMute': int(self.muted)}
        if action == 'GetVolumeDB':
            return {
                'CurrentVolume': round(5120 * math.log10(self.volume / 100))
                if self.volume
                else -32768
            }
        if action == 'GetVolumeDBRange':
            return {'MinValue': -32768, 'MaxValue': 0}
        if action == 'ListPresets':
            return {'CurrentPresetNameList': 'FactoryDefaults'}
        oldVolume = 0 if self.muted else self.volume
        if action == 'SetVolume':
            volume = int(params['DesiredVolume'])
            if not 0 <= volume <= 100:
                raise SoapError(601, 'Volume out of range')
            self.volume = volume
        elif action == 'SetMute':
            self.muted = {
                '1': True,
                '0': False,
                'true': True,
                'false': False,
                'yes': True,
                'no': False,
            }[params['DesiredMute'].lower()]
        elif action == 'SelectPreset' and params['PresetName'] == 'FactoryDefaults':
            self.volume, self.muted = 100, False
        else:
            raise SoapError(401, 'Invalid Action')
        state = self.state()
        if oldVolume != (0 if self.muted else self.volume) and state in (
            'PLAYING',
            'PAUSED_PLAYBACK',
        ):
            self.start(self.elapsed(), state == 'PAUSED_PLAYBACK')
        return {}


def connectionInfo(action, params):
    if action == 'GetProtocolInfo':
        return {'Source': '', 'Sink': 'http-get:*:*:*'}
    if action == 'GetCurrentConnectionIDs':
        return {'ConnectionIDs': 0}
    if action == 'GetCurrentConnectionInfo':
        if params.get('ConnectionID', '0') != '0':
            raise SoapError(706, 'Invalid connection reference')
        return {
            'RcsID': 0,
            'AVTransportID': 0,
            'ProtocolInfo': 'http-get:*:*:*',
            'PeerConnectionManager': '',
            'PeerConnectionID': -1,
            'Direction': 'Input',
            'Status': 'OK',
        }
    raise SoapError(401, 'Invalid Action')


localPlayer = LocalPlayer()


def parseSoap(data):
    body = ET.fromstring(data).find('{*}Body')
    if body is None or len(body) != 1:
        raise ValueError('Invalid SOAP body')
    node = body[0]
    params = {el.tag.split('}')[-1]: el.text or '' for el in node}
    if params.pop('InstanceID', '0') != '0':
        raise SoapError(718, 'Invalid InstanceID')
    return node.tag.split('}')[-1], params


def allowedOrigin(origin, host):
    # 原生 DLNA 客户端不带 Origin，直接打开 index.html 时 Origin 为 null。
    if not origin or origin == 'null':
        return True
    try:
        url = parse.urlsplit(httpUrl(origin))
        if url.netloc == host or url.hostname == 'localhost' or url.hostname.endswith('.local'):
            return True
        return ipaddress.ip_address(url.hostname).is_private
    except ValueError:
        return False


class Handler(BaseHTTPRequestHandler):
    timeout = 15

    def log_request(self, code='-', size='-'):
        # 不将可能包含签名、令牌的媒体地址写到访问日志中。
        path = getattr(self, 'path', '').partition('?')[0]
        self.log_message('%s %s %s', self.command, path, code)

    def respond(self, body, contentType, status=200):
        self.send_response(status)
        self.send_header('Content-Type', contentType + '; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        origin = self.headers.get('Origin')
        if origin and allowedOrigin(origin, self.headers.get('Host')):
            self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(body)

    def sendXml(self, data, status=200):
        self.respond(data.encode('utf-8'), 'text/xml', status)

    def sendJson(self, obj):
        self.respond(json.dumps(obj, ensure_ascii=False).encode('utf-8'), 'application/json')

    def do_GET(self):
        path = self.path.partition('?')[0]
        if path == '/info':
            if not allowedOrigin(self.headers.get('Origin'), self.headers.get('Host')):
                return self.send_error(403)
            return self.sendJson(dlna.getInfos())
        if path == '/dlna/info.xml':
            return self.sendXml(xmlreplayer.desc())
        for name in SERVICES:
            if path == f'/dlna/{name}_scpd.xml':
                return self.sendXml(getattr(xmlreplayer, name + '_scpd')())
        if path == '/favicon.ico':
            self.send_response(204)
            self.end_headers()
            return
        if path not in ('/', '/index.html'):
            return self.send_error(404)
        try:
            with open(
                os.path.join(os.path.dirname(os.path.abspath(__file__)), 'index.html'), 'rb'
            ) as f:
                data = f.read()
        except OSError:
            return self.send_error(404)
        self.respond(data, 'text/html')

    def do_POST(self):
        if not allowedOrigin(self.headers.get('Origin'), self.headers.get('Host')):
            return self.send_error(403)
        path, _, query = self.path.partition('?')
        for name in SERVICES:
            if path == f'/dlna/_urn:schemas-upnp-org:service:{name}_control':
                return self.control(name)
        if path not in ('/play', '/pause', '/stop', '/position', '/seek'):
            return self.send_error(404)
        try:
            params = dict(parse.parse_qsl(query, keep_blank_values=True))
            device = dlna.getDevice(params.get('url'))
            if device is None:
                raise ValueError('设备已离线或不存在')
            # 一个投屏请求包含两条指令，避免其它控制请求插入两者之间。
            with device.lock:
                if path == '/play' and 'playUrl' in params:
                    result = device.setPlayUrl(httpUrl(params['playUrl'].strip()))
                    device.play()
                elif path == '/seek':
                    target = params.get('seek', '')
                    parseTime(target)
                    result = device.seek(target)
                else:
                    actions = {
                        '/pause': device.pause,
                        '/play': device.play,
                        '/stop': device.stop,
                        '/position': device.getPosition,
                    }
                    result = actions[path]()
        except (OSError, HTTPException, ValueError) as exc:
            return self.sendJson({'code': -1, 'msg': str(exc)})
        self.sendJson({'code': 0, 'msg': result.decode('utf-8', 'replace')})

    def control(self, service):
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= MAX_XML_SIZE:
                raise ValueError('Invalid Content-Length')
            body = self.rfile.read(length)
            if len(body) != length:
                raise ValueError('Incomplete SOAP body')
            action, params = parseSoap(body)
            with localPlayer.lock:
                if service == 'AVTransport':
                    values = localPlayer.transport(action, params)
                elif service == 'RenderingControl':
                    values = localPlayer.rendering(action, params)
                else:
                    values = connectionInfo(action, params)
        except SoapError as exc:
            return self.fault(exc.code, str(exc))
        except (ET.ParseError, ValueError, LookupError):
            return self.fault(402, 'Invalid Args')
        except (OSError, subprocess.SubprocessError) as exc:
            self.log_error('Player error: %s', exc)
            return self.fault(501, 'Player error')
        self.sendXml(xmlreplayer.actionResp(action, service, xmlFields(values)))

    def fault(self, code, message):
        self.sendXml(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
            '<s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>'
            '<detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0">'
            f'<errorCode>{code}</errorCode><errorDescription>{htmlEncode(message)}</errorDescription>'
            '</UPnPError></detail></s:Fault></s:Body></s:Envelope>',
            500,
        )

    def do_SUBSCRIBE(self):
        timeout = self.headers.get('TIMEOUT', '')
        if not re.fullmatch(r'Second-[0-9]+', timeout, re.IGNORECASE):
            timeout = 'Second-1800'
        sid = self.headers.get('SID', '')
        if not re.fullmatch(r'uuid:[a-f0-9-]+', sid, re.IGNORECASE):
            sid = 'uuid:' + str(uuid4())
        self.send_response(200)
        self.send_header('TIMEOUT', timeout)
        self.send_header('SID', sid)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_UNSUBSCRIBE(self):
        self.send_response(200)
        self.send_header('Content-Length', '0')
        self.end_headers()


if __name__ == '__main__':
    localIp = getLocalIp()
    host = (localIp, 8888)
    xmlreplayer = XmlReplay(*host, 'dlna({}:{})'.format(*host))
    dlna = Dlna()
    with ExitStack() as stack:
        server = stack.enter_context(ThreadingHTTPServer(host, Handler))
        if localIp != '127.0.0.1':
            loopback = stack.enter_context(ThreadingHTTPServer(('127.0.0.1', host[1]), Handler))
            threading.Thread(target=loopback.serve_forever, daemon=True).start()
            stack.callback(loopback.shutdown)
        dlna.start()
        stack.callback(dlna.close)
        print(f'Starting server, listen at: {localIp}:{host[1]}')
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            with localPlayer.lock:
                localPlayer.stop()
