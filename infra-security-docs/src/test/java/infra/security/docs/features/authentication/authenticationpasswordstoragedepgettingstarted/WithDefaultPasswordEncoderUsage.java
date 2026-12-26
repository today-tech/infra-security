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

package infra.security.docs.features.authentication.authenticationpasswordstoragedepgettingstarted;

import java.util.List;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import static infra.security.core.userdetails.User.UserBuilder;

public class WithDefaultPasswordEncoderUsage {
	public UserDetails createSingleUser() {
		// tag::createSingleUser[]
		UserDetails user = User.withDefaultPasswordEncoder()
				.username("user")
				.password("password")
				.roles("user")
				.build();
		System.out.println(user.getPassword());
		// {bcrypt}$2a$10$dXJ3SW6G7P50lGmMkkmwe.20cQQubK3.HZWzG3YB1tlRy.fqvM/BG
		// end::createSingleUser[]
		return user;
	}

	public List<UserDetails> createMultipleUsers() {
		// tag::createMultipleUsers[]
		UserBuilder users = User.withDefaultPasswordEncoder();
		UserDetails user = users
				.username("user")
				.password("password")
				.roles("USER")
				.build();
		UserDetails admin = users
				.username("admin")
				.password("password")
				.roles("USER","ADMIN")
				.build();
		// end::createMultipleUsers[]
		return List.of(user, admin);
	}
}
