/*
 * Copyright 2015 Heiko Seeberger
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.github.pjfanning.contentapi

import org.apache.pekko.actor.ActorSystem
import org.apache.pekko.http.scaladsl.Http
import org.apache.pekko.http.scaladsl.server.Directives._
import org.apache.pekko.http.scaladsl.server.Route

import scala.concurrent.ExecutionContextExecutor

object ContentApiServer {

  def main(args: Array[String]): Unit = {
    implicit val system: ActorSystem                        = ActorSystem("content-api")
    implicit val executionContext: ExecutionContextExecutor = system.dispatcher

    val apiRoutes  = new ApiRoutes()
    val dataRoutes = new DataRoutes()

    val allRoutes: Route = apiRoutes.routes ~ dataRoutes.routes

    val bindingFuture = Http().newServerAt("0.0.0.0", 8080).bind(allRoutes)

    bindingFuture.foreach { _ =>
      println(s"Server online at http://localhost:8080/")
      println("Press RETURN to stop...")
    }

    sys.addShutdownHook {
      bindingFuture
        .flatMap(_.unbind())
        .onComplete(_ => system.terminate())
    }

    // Keep alive
    scala.concurrent.Await.result(system.whenTerminated, scala.concurrent.duration.Duration.Inf)
  }
}
