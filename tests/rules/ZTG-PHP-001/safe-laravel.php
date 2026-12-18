<?php
$users = User::whereRaw('name LIKE ?', ['%' . $request->input('name') . '%'])->get();
