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

package infra.security.web.firewall;

import org.junit.jupiter.api.Test;

import infra.http.HttpStatus;
import infra.web.ServerHttpExchange;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

public class HttpStatusRequestRejectedHandlerTests {

  @Test
  public void httpStatusRequestRejectedHandlerUsesStatus400byDefault() throws Exception {
    HttpStatusRequestRejectedHandler sut = new HttpStatusRequestRejectedHandler();
    ServerHttpExchange context = mock(ServerHttpExchange.class);
    sut.handle(context, mock(RequestRejectedException.class));
    verify(context).sendError(HttpStatus.BAD_REQUEST);
  }

  @Test
  public void httpStatusRequestRejectedHandlerCanBeConfiguredToUseStatus() throws Exception {
    httpStatusRequestRejectedHandlerCanBeConfiguredToUseStatusHelper(HttpStatus.BAD_REQUEST);
    httpStatusRequestRejectedHandlerCanBeConfiguredToUseStatusHelper(HttpStatus.FORBIDDEN);
    httpStatusRequestRejectedHandlerCanBeConfiguredToUseStatusHelper(HttpStatus.INTERNAL_SERVER_ERROR);
  }

  private void httpStatusRequestRejectedHandlerCanBeConfiguredToUseStatusHelper(HttpStatus status) throws Exception {
    HttpStatusRequestRejectedHandler sut = new HttpStatusRequestRejectedHandler(status);
    ServerHttpExchange context = mock(ServerHttpExchange.class);
    sut.handle(context, mock(RequestRejectedException.class));
    verify(context).sendError(status);
  }

}
