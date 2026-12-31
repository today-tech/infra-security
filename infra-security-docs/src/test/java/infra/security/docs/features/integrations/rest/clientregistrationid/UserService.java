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

package infra.security.docs.features.integrations.rest.clientregistrationid;

import infra.http.service.annotation.GetExchange;
import infra.http.service.annotation.HttpExchange;
import infra.security.oauth2.client.annotation.ClientRegistrationId;

/**
 * Demonstrates a service for {@link ClientRegistrationId} and HTTP Service clients.
 *
 * @author Rob Winch
 */
@HttpExchange
public interface UserService {

  // tag::getAuthenticatedUser[]
  @GetExchange("/user")
  @ClientRegistrationId("github")
  User getAuthenticatedUser();
  // end::getAuthenticatedUser[]

}
