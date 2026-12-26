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

package infra.security.docs.features.authentication.authenticationpasswordstorageargon2;

import static org.junit.Assert.assertTrue;

import infra.security.crypto.argon2.Argon2PasswordEncoder;

public class Argon2PasswordEncoderUsage {
	public void testArgon2PasswordEncoder() {
		// tag::argon2PasswordEncoder[]
		// Create an encoder with all the defaults
		Argon2PasswordEncoder encoder = Argon2PasswordEncoder.defaultsForInfraSecurity_v5_8();
		String result = encoder.encode("myPassword");
		assertTrue(encoder.matches("myPassword", result));
		// end::argon2PasswordEncoder[]
	}
}
