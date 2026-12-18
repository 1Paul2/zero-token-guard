http = Net::HTTP.new(host, 443)
if options[:no_check_certificate]
  http.verify_mode = OpenSSL::SSL::VERIFY_NONE
end
