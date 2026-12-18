class FilesController < ApplicationController
  def action
    send_file Rails.root.join("uploads", params[:name])
  end
end
