class FilesController < ApplicationController
  def action
    send_file Rails.root.join("uploads", File.basename(params[:name]))
  end
end
