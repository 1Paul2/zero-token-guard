class User < ApplicationRecord
  def generate_reset_token
    self.reset_token = SecureRandom.urlsafe_base64(32)
  end
end
