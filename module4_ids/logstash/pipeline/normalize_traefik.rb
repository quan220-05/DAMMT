require 'ipaddr'
require 'uri'

def decode_component(value)
  URI::DEFAULT_PARSER.unescape(value).force_encoding(Encoding::UTF_8).scrub
end

def connection_ip(event)
  %w[ClientAddr ClientHost].each do |field|
    address = event.get(field).to_s.strip
    if address.start_with?('[')
      address = address[1..-1].partition(']').first
    elsif address.count(':') == 1
      address = address.partition(':').first
    end
    next if address.include?('/')

    begin
      return IPAddr.new(address).to_s
    rescue IPAddr::InvalidAddressError
      next
    end
  end
  ''
end

def filter(event)
  raw_path = event.get('RequestPath').to_s
  path, separator, raw_query = raw_path.partition('?')
  uri_stem = decode_component(path)
  query_string = decode_component(raw_query.tr('+', ' '))
  values_by_key = {}

  raw_query.split('&').reject(&:empty?).each do |pair|
    key, _, value = pair.partition('=')
    key = decode_component(key.tr('+', ' '))
    value = decode_component(value.tr('+', ' '))
    (values_by_key[key] ||= []) << value
  end

  event.set('client_ip', connection_ip(event))
  event.set('method', event.get('RequestMethod') || 'GET')
  event.set('raw_request_path', raw_path)
  event.set('decoded_request_path', uri_stem + separator + query_string)
  event.set('uri_stem', uri_stem)
  event.set('query_string', query_string)
  event.set('query_params', values_by_key.transform_values { |values| values.length == 1 ? values.first : values })
  event.set('user_agent', event.get('request_User-Agent').to_s)
  event.set('referer', event.get('request_Referer').to_s)
  event.set('status_code', Integer(event.get('DownstreamStatus').to_s, 10, exception: false) || 0)
  origin_status = Integer(event.get('OriginStatus').to_s, 10, exception: false) || 0
  event.set('proxy_blocked', event.get('downstream_X-Blacklist-Status') == 'BLOCKED' && origin_status == 0)

  timestamp = event.get('StartUTC').to_s
  timestamp = event.get('StartLocal').to_s if timestamp.empty?
  timestamp = event.get('@timestamp').to_s if timestamp.empty?
  event.set('timestamp', timestamp)
  [event]
end
