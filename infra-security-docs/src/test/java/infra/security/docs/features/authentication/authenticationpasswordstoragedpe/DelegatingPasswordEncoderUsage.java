/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.docs.features.authentication.authenticationpasswordstoragedpe;

import java.util.HashMap;
import java.util.Map;
import infra.security.crypto.argon2.Argon2PasswordEncoder;
import infra.security.crypto.bcrypt.BCryptPasswordEncoder;
import infra.security.crypto.factory.PasswordEncoderFactories;
import infra.security.crypto.password.DelegatingPasswordEncoder;
import infra.security.crypto.password.NoOpPasswordEncoder;
import infra.security.crypto.password.PasswordEncoder;
import infra.security.crypto.password.Pbkdf2PasswordEncoder;
import infra.security.crypto.password.StandardPasswordEncoder;
import infra.security.crypto.scrypt.SCryptPasswordEncoder;

public class DelegatingPasswordEncoderUsage {
	PasswordEncoder defaultDelegatingPasswordEncoder() {
		// tag::createDefaultPasswordEncoder[]
		PasswordEncoder passwordEncoder =
				PasswordEncoderFactories.createDelegatingPasswordEncoder();
		// end::createDefaultPasswordEncoder[]
		return passwordEncoder;
	}

	PasswordEncoder customDelegatingPasswordEncoder() {
		// tag::createCustomPasswordEncoder[]
		String idForEncode = "bcrypt";
		Map encoders = new HashMap<>();
		encoders.put(idForEncode, new BCryptPasswordEncoder());
		encoders.put("noop", NoOpPasswordEncoder.getInstance());
		encoders.put("pbkdf2", Pbkdf2PasswordEncoder.defaultsForInfraSecurity_v5_5());
		encoders.put("pbkdf2@InfraSecurity", Pbkdf2PasswordEncoder.defaultsForInfraSecurity_v5_8());
		encoders.put("scrypt", SCryptPasswordEncoder.defaultsForInfraSecurity_v4_1());
		encoders.put("scrypt@InfraSecurity", SCryptPasswordEncoder.defaultsForInfraSecurity_v5_8());
		encoders.put("argon2", Argon2PasswordEncoder.defaultsForInfraSecurity_v5_2());
		encoders.put("argon2@InfraSecurity", Argon2PasswordEncoder.defaultsForInfraSecurity_v5_8());
		encoders.put("sha256", new StandardPasswordEncoder());

		PasswordEncoder passwordEncoder =
			new DelegatingPasswordEncoder(idForEncode, encoders);
		// end::createCustomPasswordEncoder[]
		return passwordEncoder;
	}
}
